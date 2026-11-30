const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn base64url_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let mut index = 0;
    while index + 3 <= bytes.len() {
        let chunk = (u32::from(bytes[index]) << 16)
            | (u32::from(bytes[index + 1]) << 8)
            | u32::from(bytes[index + 2]);
        push_six(&mut out, chunk >> 18);
        push_six(&mut out, (chunk >> 12) & 63);
        push_six(&mut out, (chunk >> 6) & 63);
        push_six(&mut out, chunk & 63);
        index += 3;
    }
    let rest = bytes.len() - index;
    if rest == 1 {
        let chunk = u32::from(bytes[index]) << 16;
        push_six(&mut out, chunk >> 18);
        push_six(&mut out, (chunk >> 12) & 63);
    } else if rest == 2 {
        let chunk = (u32::from(bytes[index]) << 16) | (u32::from(bytes[index + 1]) << 8);
        push_six(&mut out, chunk >> 18);
        push_six(&mut out, (chunk >> 12) & 63);
        push_six(&mut out, (chunk >> 6) & 63);
    }
    out
}

fn push_six(out: &mut String, value: u32) {
    out.push(ALPHABET[value as usize] as char);
}

pub fn base64url_decode_strict(input: &str) -> Option<Vec<u8>> {
    if input.len() % 4 == 1 {
        return None;
    }
    let mut values = Vec::with_capacity(input.len());
    for byte in input.bytes() {
        values.push(decode_char(byte)?);
    }
    let rest = input.len() % 4;
    if rest == 2 {
        let last = *values.last()?;
        if last & 0b00_1111 != 0 {
            return None;
        }
    } else if rest == 3 {
        let last = *values.last()?;
        if last & 0b00_0011 != 0 {
            return None;
        }
    }
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut index = 0;
    while index + 4 <= values.len() {
        let chunk = (u32::from(values[index]) << 18)
            | (u32::from(values[index + 1]) << 12)
            | (u32::from(values[index + 2]) << 6)
            | u32::from(values[index + 3]);
        out.push((chunk >> 16) as u8);
        out.push((chunk >> 8) as u8);
        out.push(chunk as u8);
        index += 4;
    }
    if rest == 2 {
        let chunk = (u32::from(values[index]) << 18) | (u32::from(values[index + 1]) << 12);
        out.push((chunk >> 16) as u8);
    } else if rest == 3 {
        let chunk = (u32::from(values[index]) << 18)
            | (u32::from(values[index + 1]) << 12)
            | (u32::from(values[index + 2]) << 6);
        out.push((chunk >> 16) as u8);
        out.push((chunk >> 8) as u8);
    }
    if base64url_encode(&out) != input {
        return None;
    }
    Some(out)
}

fn decode_char(byte: u8) -> Option<u8> {
    ALPHABET
        .iter()
        .position(|item| *item == byte)
        .map(|index| index as u8)
}
