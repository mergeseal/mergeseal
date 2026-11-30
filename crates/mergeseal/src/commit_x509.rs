//! Ed25519 X.509 chain checks for the portable keyless profile.
//! The certificate profile is the one `spec/v0.2/SPEC.md` requires.

use crate::ed25519::verify_strict;

const MEDIA: &str = "application/vnd.dev.mergeseal.keyless.v1+json";
const PAYLOAD_TYPE: &str = "application/vnd.dev.mergeseal.keyless.v1";
const SPKI_PREFIX: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
const ED_ALG: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];

struct Cert {
    raw: Vec<u8>,
    tbs: Vec<u8>,
    signature: Vec<u8>,
    issuer_name: Vec<u8>,
    subject_name: Vec<u8>,
    public_key: [u8; 32],
    not_before: u64,
    not_after: u64,
    names: Vec<String>,
    issuer_ext: Option<String>,
    digital_signature: bool,
    code_signing: bool,
    ca: bool,
    has_key_usage: bool,
    key_cert_sign: bool,
    path_len: Option<u64>,
}

struct Node<'a> {
    tag: u8,
    full: &'a [u8],
    body: &'a [u8],
    children: Vec<Node<'a>>,
}

pub(crate) struct BundleCheck<'a> {
    pub media_type: &'a str,
    pub payload_b64: &'a str,
    pub payload_type: &'a str,
    pub key_id: &'a str,
    pub sig_b64: &'a str,
    pub chain: &'a [String],
    pub now_ms: u64,
    pub root_pem: &'a str,
    pub identity: &'a str,
    pub issuer: &'a str,
}

pub(crate) fn open_bundle(bundle: &BundleCheck<'_>) -> Result<Vec<u8>, &'static str> {
    if bundle.media_type != MEDIA || bundle.payload_type != PAYLOAD_TYPE || bundle.chain.is_empty()
    {
        return Err("invalid_certificate");
    }
    let payload = decode_b64(bundle.payload_b64).ok_or("invalid_certificate")?;
    let signature = decode_b64(bundle.sig_b64).ok_or("invalid_certificate")?;
    let leaf = chain_trusts(bundle.chain, bundle.root_pem, bundle.now_ms)?;
    if !leaf.names.iter().any(|name| name == bundle.identity) {
        return Err("identity");
    }
    if leaf.issuer != bundle.issuer {
        return Err("issuer");
    }
    let authenticated = dsse_pae(bundle.payload_type, &payload);
    let key_ok = bundle.key_id.is_empty() || bundle.key_id == crate::to_hex(&leaf.public_key);
    if !key_ok || !verify_strict(&leaf.public_key, &authenticated, &signature) {
        return Err("bad_signature");
    }
    Ok(payload)
}

struct Leaf {
    public_key: [u8; 32],
    names: Vec<String>,
    issuer: String,
}

fn chain_trusts(chain: &[String], root_pem: &str, now_ms: u64) -> Result<Leaf, &'static str> {
    let mut certs = Vec::with_capacity(chain.len());
    for pem in chain {
        certs.push(parse_pem(pem).ok_or("invalid_certificate")?);
    }
    let root = parse_pem(root_pem).ok_or("invalid_certificate")?;
    if certs.is_empty() || certs[0].ca {
        return Err("invalid_certificate");
    }
    for index in 1..certs.len() {
        if !signed_by(&certs[index - 1], &certs[index]) || !issuer_ok(&certs[index], index - 1) {
            return Err("invalid_certificate");
        }
        if !in_window(&certs[index], now_ms) {
            return Err("invalid_certificate");
        }
    }
    let leaf = &certs[0];
    if !leaf.digital_signature || !leaf.code_signing || leaf.names.is_empty() {
        return Err("invalid_certificate");
    }
    let Some(leaf_issuer) = leaf.issuer_ext.clone() else {
        return Err("invalid_certificate");
    };
    if now_ms < leaf.not_before || now_ms >= leaf.not_after {
        return Err("expired");
    }
    let last = certs.last().ok_or("invalid_certificate")?;
    if !signed_by(last, &root) || !in_window(&root, now_ms) {
        return Err("invalid_certificate");
    }
    if last.raw != root.raw {
        if !issuer_ok(&root, certs.len() - 1) {
            return Err("invalid_certificate");
        }
    } else if certs.len() == 1 && !issuer_ok(&root, 0) {
        return Err("invalid_certificate");
    }
    Ok(Leaf {
        public_key: leaf.public_key,
        names: leaf.names.clone(),
        issuer: leaf_issuer,
    })
}

fn signed_by(child: &Cert, parent: &Cert) -> bool {
    child.issuer_name == parent.subject_name
        && verify_strict(&parent.public_key, &child.tbs, &child.signature)
}

fn issuer_ok(cert: &Cert, between: usize) -> bool {
    if !cert.ca || !cert.has_key_usage || !cert.key_cert_sign {
        return false;
    }
    cert.path_len.is_none_or(|limit| between <= limit as usize)
}

fn in_window(cert: &Cert, now_ms: u64) -> bool {
    now_ms >= cert.not_before && now_ms < cert.not_after
}

fn dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = format!("DSSEv1 {} ", payload_type.len()).into_bytes();
    out.extend_from_slice(payload_type.as_bytes());
    out.extend_from_slice(format!(" {} ", payload.len()).as_bytes());
    out.extend_from_slice(payload);
    out
}

fn parse_pem(pem: &str) -> Option<Cert> {
    let der = one_certificate(pem)?;
    parse_cert(&der)
}

fn one_certificate(pem: &str) -> Option<Vec<u8>> {
    let normalized = pem.replace("\r\n", "\n");
    let mut count = 0;
    let mut body = String::new();
    let mut inside = false;
    for line in normalized.split('\n') {
        if line.starts_with("-----BEGIN CERTIFICATE-----") {
            count += 1;
            inside = true;
            continue;
        }
        if line.starts_with("-----END CERTIFICATE-----") {
            inside = false;
            continue;
        }
        if inside {
            body.push_str(line.trim());
        }
    }
    if count != 1 {
        return None;
    }
    decode_b64(&body)
}

fn parse_cert(der: &[u8]) -> Option<Cert> {
    let node = parse_der(der)?;
    if node.tag != 0x30 || node.children.len() < 3 {
        return None;
    }
    let tbs_node = node.children.first()?;
    if tbs_node.tag != 0x30 || tbs_node.children.len() < 7 {
        return None;
    }
    if node.children.get(1)?.full != ED_ALG {
        return None;
    }
    let signature = bit_string(node.children.get(2)?, 64)?;
    let issuer_name = named(tbs_node, 3)?;
    let subject_name = named(tbs_node, 5)?;
    let (not_before, not_after) = validity(tbs_node.children.get(4)?)?;
    let public_key = spki(tbs_node.children.get(6)?)?;
    let extensions = tbs_node.children.iter().find(|child| child.tag == 0xa3)?;
    let fields = read_extensions(extensions)?;
    Some(Cert {
        raw: der.to_vec(),
        tbs: tbs_node.full.to_vec(),
        signature,
        issuer_name,
        subject_name,
        public_key,
        not_before,
        not_after,
        names: fields.names,
        issuer_ext: fields.issuer,
        digital_signature: fields.digital_signature,
        code_signing: fields.code_signing,
        ca: fields.ca,
        has_key_usage: fields.has_key_usage,
        key_cert_sign: fields.key_cert_sign,
        path_len: fields.path_len,
    })
}

fn named(tbs: &Node<'_>, index: usize) -> Option<Vec<u8>> {
    let node = tbs.children.get(index)?;
    if node.tag != 0x30 {
        return None;
    }
    Some(node.full.to_vec())
}

fn validity(node: &Node<'_>) -> Option<(u64, u64)> {
    if node.tag != 0x30 || node.children.len() != 2 {
        return None;
    }
    let not_before = read_time(node.children.first()?)?;
    let not_after = read_time(node.children.get(1)?)?;
    Some((not_before, not_after))
}

fn spki(node: &Node<'_>) -> Option<[u8; 32]> {
    if node.tag != 0x30 || node.body.len() != SPKI_PREFIX.len() + 32 {
        return None;
    }
    if &node.body[..SPKI_PREFIX.len()] != SPKI_PREFIX {
        return None;
    }
    node.body[SPKI_PREFIX.len()..].try_into().ok()
}

fn bit_string(node: &Node<'_>, length: usize) -> Option<Vec<u8>> {
    if node.tag != 0x03 || node.body.len() != length + 1 || node.body.first() != Some(&0) {
        return None;
    }
    Some(node.body[1..].to_vec())
}

struct ExtFields {
    names: Vec<String>,
    issuer: Option<String>,
    digital_signature: bool,
    code_signing: bool,
    ca: bool,
    has_key_usage: bool,
    key_cert_sign: bool,
    path_len: Option<u64>,
}

fn read_extensions(node: &Node<'_>) -> Option<ExtFields> {
    if node.tag != 0xa3 || node.children.len() != 1 {
        return None;
    }
    let list = node.children.first()?;
    if list.tag != 0x30 {
        return None;
    }
    let basic_oid = oid(&[2, 5, 29, 19]);
    let usage_oid = oid(&[2, 5, 29, 15]);
    let san_oid = oid(&[2, 5, 29, 17]);
    let eku_oid = oid(&[2, 5, 29, 37]);
    let issuer_v2 = oid(&[1, 3, 6, 1, 4, 1, 57264, 1, 8]);
    let issuer_v1 = oid(&[1, 3, 6, 1, 4, 1, 57264, 1, 1]);
    let code_signing = oid(&[1, 3, 6, 1, 5, 5, 7, 3, 3]);
    let mut names = Vec::new();
    let mut v1 = None;
    let mut v2 = None;
    let mut digital_signature = false;
    let mut saw_basic = false;
    let mut saw_usage = false;
    let mut ca = false;
    let mut path_len = None;
    let mut key_cert_sign = false;
    let mut has_code_signing = false;
    for extension in &list.children {
        if extension.tag != 0x30 || extension.children.is_empty() {
            return None;
        }
        let oid_node = extension.children.first()?;
        if oid_node.tag != 0x06 {
            return None;
        }
        let value = extension.children.last()?;
        if value.tag != 0x04 {
            return None;
        }
        if oid_node.body == basic_oid {
            if saw_basic {
                return None;
            }
            saw_basic = true;
            let basic = read_basic(value.body)?;
            ca = basic.0;
            path_len = basic.1;
        } else if oid_node.body == usage_oid {
            if saw_usage {
                return None;
            }
            saw_usage = true;
            let bits = parse_one(value.body)?;
            digital_signature = usage_bit(&bits, 0);
            key_cert_sign = usage_bit(&bits, 5);
        } else if oid_node.body == san_oid {
            names.extend(read_names(value.body)?);
        } else if oid_node.body == eku_oid {
            has_code_signing = eku_has(value.body, &code_signing);
        } else if oid_node.body == issuer_v2 {
            v2 = Some(read_utf8(value.body)?);
        } else if oid_node.body == issuer_v1 {
            v1 = Some(std::str::from_utf8(value.body).ok()?.to_string());
        }
    }
    if v1.is_some() && v2.is_some() && v1 != v2 {
        return None;
    }
    Some(ExtFields {
        names,
        issuer: v2.or(v1),
        digital_signature,
        code_signing: has_code_signing,
        ca,
        has_key_usage: saw_usage,
        key_cert_sign,
        path_len,
    })
}

fn read_basic(body: &[u8]) -> Option<(bool, Option<u64>)> {
    let node = parse_one(body)?;
    if node.tag != 0x30 {
        return None;
    }
    let mut ca = false;
    let mut index = 0;
    if let Some(first) = node.children.first() {
        if first.tag == 0x01 {
            if first.body.len() != 1 || (first.body[0] != 0x00 && first.body[0] != 0xff) {
                return None;
            }
            ca = first.body[0] == 0xff;
            index = 1;
        }
    }
    let Some(next) = node.children.get(index) else {
        return Some((ca, None));
    };
    if !ca || next.tag != 0x02 || node.children.len() != index + 1 {
        return None;
    }
    Some((ca, Some(read_uint(next.body)?)))
}

fn read_names(body: &[u8]) -> Option<Vec<String>> {
    let node = parse_one(body)?;
    if node.tag != 0x30 {
        return None;
    }
    let mut names = Vec::new();
    for name in &node.children {
        if name.tag == 0x86 || name.tag == 0x81 {
            names.push(ascii(name.body)?);
        }
    }
    Some(names)
}

fn read_utf8(body: &[u8]) -> Option<String> {
    let node = parse_one(body)?;
    if node.tag != 0x0c {
        return None;
    }
    Some(std::str::from_utf8(node.body).ok()?.to_string())
}

fn eku_has(body: &[u8], want: &[u8]) -> bool {
    let Some(node) = parse_one(body) else {
        return false;
    };
    if node.tag != 0x30 {
        return false;
    }
    node.children
        .iter()
        .any(|child| child.tag == 0x06 && child.body == want)
}

fn usage_bit(node: &Node<'_>, bit: usize) -> bool {
    if node.tag != 0x03 || node.body.len() < 2 {
        return false;
    }
    let unused = node.body[0] as usize;
    if unused > 7 {
        return false;
    }
    let data = &node.body[1..];
    let total = data.len() * 8 - unused;
    if bit >= total {
        return false;
    }
    let byte = data[bit / 8];
    let mask = 0x80u8 >> (bit % 8);
    byte & mask != 0
}

fn read_uint(body: &[u8]) -> Option<u64> {
    if body.is_empty() || body.len() > 4 || body[0] & 0x80 != 0 {
        return None;
    }
    let mut value = 0u64;
    for byte in body {
        value = value * 256 + u64::from(*byte);
    }
    Some(value)
}

fn ascii(body: &[u8]) -> Option<String> {
    if body.iter().any(|byte| *byte < 0x20 || *byte > 0x7e) {
        return None;
    }
    Some(std::str::from_utf8(body).ok()?.to_string())
}

fn read_time(node: &Node<'_>) -> Option<u64> {
    let text = std::str::from_utf8(node.body).ok()?;
    let (year, rest) = if node.tag == 0x17
        && text.len() == 13
        && text.as_bytes()[12] == b'Z'
        && text.as_bytes()[..12]
            .iter()
            .all(|byte| byte.is_ascii_digit())
    {
        let yy = text[..2].parse::<i32>().ok()?;
        let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
        (year, &text[2..12])
    } else if node.tag == 0x18
        && text.len() == 15
        && text.as_bytes()[14] == b'Z'
        && text.as_bytes()[..14]
            .iter()
            .all(|byte| byte.is_ascii_digit())
    {
        let year = text[..4].parse::<i32>().ok()?;
        (year, &text[4..14])
    } else {
        return None;
    };
    let month = rest[0..2].parse::<u32>().ok()?;
    let day = rest[2..4].parse::<u32>().ok()?;
    let hour = rest[4..6].parse::<u32>().ok()?;
    let minute = rest[6..8].parse::<u32>().ok()?;
    let second = rest[8..10].parse::<u32>().ok()?;
    if !(1..=12).contains(&month) || day < 1 || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    if !valid_ymd(year, month, day) {
        return None;
    }
    unix_ms(year, month, day, hour, minute, second)
}

fn valid_ymd(year: i32, month: u32, day: u32) -> bool {
    let dim = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap(year) => 29,
        2 => 28,
        _ => return false,
    };
    day >= 1 && day <= dim
}

fn leap(year: i32) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn unix_ms(year: i32, month: u32, day: u32, hour: u32, minute: u32, second: u32) -> Option<u64> {
    let days = days_from_civil(year, month as i32, day as i32);
    if days < 0 {
        return None;
    }
    let secs = (days as u64)
        .checked_mul(86_400)?
        .checked_add(u64::from(hour) * 3_600)?
        .checked_add(u64::from(minute) * 60)?
        .checked_add(u64::from(second))?;
    secs.checked_mul(1_000)
}

fn days_from_civil(year: i32, month: i32, day: i32) -> i32 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = (year - era * 400) as u32;
    let month_prime = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * month_prime + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy as u32;
    era * 146_097 + doe as i32 - 719_468
}

fn oid(arcs: &[u64]) -> Vec<u8> {
    let mut body = Vec::new();
    push_base128(&mut body, arcs[0] * 40 + arcs[1]);
    for arc in &arcs[2..] {
        push_base128(&mut body, *arc);
    }
    body
}

fn push_base128(out: &mut Vec<u8>, mut value: u64) {
    let mut stack = [0u8; 10];
    let mut count = 0;
    stack[count] = (value & 0x7f) as u8;
    count += 1;
    value >>= 7;
    while value > 0 {
        stack[count] = ((value & 0x7f) as u8) | 0x80;
        count += 1;
        value >>= 7;
    }
    while count > 0 {
        count -= 1;
        out.push(stack[count]);
    }
}

fn parse_one(body: &[u8]) -> Option<Node<'_>> {
    parse_der(body)
}

fn parse_der(input: &[u8]) -> Option<Node<'_>> {
    let (node, next) = parse_at(input, 0, input.len())?;
    if next != input.len() {
        return None;
    }
    Some(node)
}

/// `limit` is the end of the enclosing body. A child cannot read past it.
fn parse_at(input: &[u8], offset: usize, limit: usize) -> Option<(Node<'_>, usize)> {
    if limit > input.len() || offset >= limit {
        return None;
    }
    let tag = *input.get(offset)?;
    let (length, header) = read_length(input, offset + 1, limit)?;
    let end = header.checked_add(length)?;
    if end > limit {
        return None;
    }
    let mut children = Vec::new();
    if tag & 0x20 != 0 {
        let mut cursor = header;
        while cursor < end {
            let (child, next) = parse_at(input, cursor, end)?;
            if next <= cursor {
                return None;
            }
            children.push(child);
            cursor = next;
        }
    }
    Some((
        Node {
            tag,
            full: &input[offset..end],
            body: &input[header..end],
            children,
        },
        end,
    ))
}

fn read_length(input: &[u8], offset: usize, limit: usize) -> Option<(usize, usize)> {
    if offset >= limit {
        return None;
    }
    let first = *input.get(offset)?;
    if first < 0x80 {
        return Some((usize::from(first), offset + 1));
    }
    if first == 0x80 {
        return None;
    }
    let nbytes = (first & 0x7f) as usize;
    if nbytes == 0 || nbytes > 3 {
        return None;
    }
    let header_end = offset + 1 + nbytes;
    if header_end > limit {
        return None;
    }
    let mut length = 0usize;
    for byte in input.get(offset + 1..header_end)? {
        length = (length << 8) | usize::from(*byte);
    }
    if length < 0x80 || (nbytes > 1 && input.get(offset + 1) == Some(&0)) {
        return None;
    }
    Some((length, header_end))
}

fn decode_b64(input: &str) -> Option<Vec<u8>> {
    if input.is_empty() || input.len() % 4 != 0 {
        return None;
    }
    let padding = if input.ends_with("==") {
        2
    } else if input.ends_with('=') {
        1
    } else {
        0
    };
    let bytes = input.as_bytes();
    let mut values = vec![0u8; bytes.len()];
    for (index, byte) in bytes.iter().enumerate().take(bytes.len() - padding) {
        values[index] = b64_value(*byte)?;
    }
    if padding == 1 && values[bytes.len() - 2] & 0b0011 != 0 {
        return None;
    }
    if padding == 2 && values[bytes.len() - 3] & 0b00_1111 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3 - padding);
    let mut index = 0;
    while index < bytes.len() {
        let chunk = (u32::from(values[index]) << 18)
            | (u32::from(values[index + 1]) << 12)
            | (u32::from(values[index + 2]) << 6)
            | u32::from(values[index + 3]);
        if out.len() < bytes.len() / 4 * 3 - padding {
            out.push((chunk >> 16) as u8);
        }
        if out.len() < bytes.len() / 4 * 3 - padding {
            out.push((chunk >> 8) as u8);
        }
        if out.len() < bytes.len() / 4 * 3 - padding {
            out.push(chunk as u8);
        }
        index += 4;
    }
    Some(out)
}

fn b64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_der, unix_ms};

    #[test]
    fn unix_ms_matches_known_instants() {
        assert_eq!(unix_ms(1970, 1, 1, 0, 0, 0), Some(0));
        assert_eq!(unix_ms(2020, 1, 1, 0, 0, 0), Some(1_577_836_800_000));
        assert_eq!(unix_ms(2023, 11, 14, 22, 13, 20), Some(1_700_000_000_000));
        assert_eq!(unix_ms(2023, 11, 14, 22, 23, 20), Some(1_700_000_600_000));
        assert_eq!(unix_ms(2040, 1, 1, 0, 0, 0), Some(2_208_988_800_000));
    }

    #[test]
    fn nested_value_inside_its_parent_parses() {
        let der = [0x30, 0x02, 0x05, 0x00];
        let node = parse_der(&der).expect("sequence of null");
        assert_eq!(node.children.len(), 1);
        assert_eq!(node.children[0].tag, 0x05);
        assert!(node.children[0].body.is_empty());
    }

    #[test]
    fn constructed_child_cannot_escape_its_parent() {
        // Outer SEQUENCE covers the buffer. The inner SEQUENCE is 2 bytes.
        // Its child claims 4 content bytes and would consume the trailing
        // octets that sit outside that inner body.
        let der = [0x30, 0x08, 0x30, 0x02, 0x30, 0x04, 0x01, 0x02, 0x03, 0x04];
        assert!(parse_der(&der).is_none());
    }
}
