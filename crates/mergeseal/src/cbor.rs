const MAX_DEPTH: usize = 16;

#[derive(Debug)]
pub struct CborError;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cbor {
    Int(i128),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(u64, Cbor)>),
}

pub fn canonical_cbor(bytes: &[u8]) -> Result<Vec<u8>, CborError> {
    let value = decode(bytes)?;
    let encoded = encode(&value)?;
    if encoded.as_slice() != bytes {
        return Err(CborError);
    }
    Ok(encoded)
}

pub fn decode(bytes: &[u8]) -> Result<Cbor, CborError> {
    let mut reader = Reader { bytes, offset: 0 };
    let value = read_value(&mut reader, 0)?;
    if reader.offset != bytes.len() {
        return Err(CborError);
    }
    Ok(value)
}

pub fn encode(value: &Cbor) -> Result<Vec<u8>, CborError> {
    let mut out = Vec::new();
    write_value(value, 0, &mut out)?;
    Ok(out)
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl Reader<'_> {
    fn u8(&mut self) -> Result<u8, CborError> {
        let byte = *self.bytes.get(self.offset).ok_or(CborError)?;
        self.offset += 1;
        Ok(byte)
    }

    fn take(&mut self, length: usize) -> Result<Vec<u8>, CborError> {
        let end = self.offset.checked_add(length).ok_or(CborError)?;
        if end > self.bytes.len() {
            return Err(CborError);
        }
        let slice = self.bytes[self.offset..end].to_vec();
        self.offset = end;
        Ok(slice)
    }
}

fn read_value(reader: &mut Reader<'_>, depth: usize) -> Result<Cbor, CborError> {
    let initial = reader.u8()?;
    let major = initial >> 5;
    let additional = initial & 0x1f;
    if additional == 31 || major == 6 || major == 7 || additional > 27 {
        return Err(CborError);
    }
    let argument = read_argument(reader, additional)?;
    if minimal_additional(argument) != additional {
        return Err(CborError);
    }
    if (major == 4 || major == 5) && depth >= MAX_DEPTH {
        return Err(CborError);
    }
    if major == 0 {
        return Ok(Cbor::Int(i128::from(argument)));
    }
    if major == 1 {
        return Ok(Cbor::Int(-1 - i128::from(argument)));
    }
    let remaining = reader.bytes.len() - reader.offset;
    if argument > remaining as u64 {
        return Err(CborError);
    }
    let length = argument as usize;
    if major == 2 {
        return Ok(Cbor::Bytes(reader.take(length)?));
    }
    if major == 3 {
        let raw = reader.take(length)?;
        let text = String::from_utf8(raw).map_err(|_| CborError)?;
        return Ok(Cbor::Text(text));
    }
    if major == 4 {
        let mut items = Vec::with_capacity(length);
        for _ in 0..length {
            items.push(read_value(reader, depth + 1)?);
        }
        return Ok(Cbor::Array(items));
    }
    if major == 5 {
        let mut entries = Vec::with_capacity(length);
        let mut previous: Option<u64> = None;
        for _ in 0..length {
            let key = read_value(reader, depth + 1)?;
            let Cbor::Int(index) = key else {
                return Err(CborError);
            };
            if index < 0 || index > i128::from(u64::MAX) {
                return Err(CborError);
            }
            let key_u = index as u64;
            if previous.is_some_and(|prior| key_u <= prior) {
                return Err(CborError);
            }
            previous = Some(key_u);
            entries.push((key_u, read_value(reader, depth + 1)?));
        }
        return Ok(Cbor::Map(entries));
    }
    Err(CborError)
}

fn read_argument(reader: &mut Reader<'_>, additional: u8) -> Result<u64, CborError> {
    if additional < 24 {
        return Ok(u64::from(additional));
    }
    let width = match additional {
        24 => 1,
        25 => 2,
        26 => 4,
        _ => 8,
    };
    let mut value = 0u64;
    for _ in 0..width {
        value = (value << 8) | u64::from(reader.u8()?);
    }
    Ok(value)
}

fn write_value(value: &Cbor, depth: usize, out: &mut Vec<u8>) -> Result<(), CborError> {
    match value {
        Cbor::Int(integer) => write_int(*integer, out),
        Cbor::Bytes(bytes) => {
            write_uint(2, bytes.len() as u64, out)?;
            out.extend_from_slice(bytes);
            Ok(())
        }
        Cbor::Text(text) => {
            let bytes = text.as_bytes();
            write_uint(3, bytes.len() as u64, out)?;
            out.extend_from_slice(bytes);
            Ok(())
        }
        Cbor::Array(items) => {
            if depth >= MAX_DEPTH {
                return Err(CborError);
            }
            write_uint(4, items.len() as u64, out)?;
            for item in items {
                write_value(item, depth + 1, out)?;
            }
            Ok(())
        }
        Cbor::Map(entries) => {
            if depth >= MAX_DEPTH {
                return Err(CborError);
            }
            let mut ordered = entries.clone();
            ordered.sort_by_key(|(key, _)| *key);
            write_uint(5, ordered.len() as u64, out)?;
            let mut previous: Option<u64> = None;
            for (key, item) in &ordered {
                if previous.is_some_and(|prior| *key <= prior) {
                    return Err(CborError);
                }
                previous = Some(*key);
                write_uint(0, *key, out)?;
                write_value(item, depth + 1, out)?;
            }
            Ok(())
        }
    }
}

fn write_int(value: i128, out: &mut Vec<u8>) -> Result<(), CborError> {
    if value >= 0 {
        if value > i128::from(u64::MAX) {
            return Err(CborError);
        }
        return write_uint(0, value as u64, out);
    }
    let argument = -1 - value;
    if argument < 0 || argument > i128::from(u64::MAX) {
        return Err(CborError);
    }
    write_uint(1, argument as u64, out)
}

fn write_uint(major: u8, value: u64, out: &mut Vec<u8>) -> Result<(), CborError> {
    let additional = minimal_additional(value);
    out.push((major << 5) | additional);
    let width = match additional {
        0..=23 => return Ok(()),
        24 => 1,
        25 => 2,
        26 => 4,
        _ => 8,
    };
    for shift in (0..width).rev() {
        out.push((value >> (shift * 8)) as u8);
    }
    Ok(())
}

fn minimal_additional(value: u64) -> u8 {
    if value < 24 {
        value as u8
    } else if value < 256 {
        24
    } else if value < 65536 {
        25
    } else if value < (1u64 << 32) {
        26
    } else {
        27
    }
}
