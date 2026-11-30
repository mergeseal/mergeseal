use std::sync::LazyLock;

use ed25519_dalek::{verify_batch, Signature, VerifyingKey};
use num_bigint::{BigInt, Sign};

static PRIME: LazyLock<BigInt> = LazyLock::new(|| (BigInt::from(1) << 255) - 19);
static CURVE_D: LazyLock<BigInt> = LazyLock::new(|| {
    let inv = mod_pow(&BigInt::from(121666), &(&*PRIME - 2), &PRIME);
    field_mod(&(&BigInt::from(-121665) * inv), &PRIME)
});

const L_BYTES: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

struct Point {
    x: BigInt,
    y: BigInt,
}

pub fn inspect_ed25519(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() == 64 {
        inspect_signature(bytes)
    } else {
        inspect_public_key(bytes)
    }
}

pub fn public_key_ok(bytes: &[u8; 32]) -> bool {
    // from_bytes accepts small-order points. verify_strict rejects them.
    VerifyingKey::from_bytes(bytes).is_ok_and(|key| !key.is_weak())
}

/// Strict Ed25519 over the bytes as received.
/// Canonical R and `S < L` are checked before dalek, including on the batch path.
/// The bigint point walk in `inspect_ed25519` stays available for reason strings.
pub fn verify_strict(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(key_bytes) = <[u8; 32]>::try_from(public_key) else {
        return false;
    };
    let Ok(sig_bytes) = <[u8; 64]>::try_from(signature) else {
        return false;
    };
    verify_one(&key_bytes, message, &sig_bytes)
}

/// Batch when several signatures are valid together. A batch failure falls
/// back to `verify_strict` so a bad signature still rejects.
pub fn verify_many(keys: &[[u8; 32]], messages: &[&[u8]], signatures: &[[u8; 64]]) -> bool {
    if keys.len() != messages.len() || keys.len() != signatures.len() {
        return false;
    }
    if keys.len() < 3 {
        return keys
            .iter()
            .zip(messages.iter().zip(signatures.iter()))
            .all(|(key, (message, signature))| verify_one(key, message, signature));
    }
    let mut verifying = Vec::with_capacity(keys.len());
    let mut sigs = Vec::with_capacity(keys.len());
    for (key, signature) in keys.iter().zip(signatures.iter()) {
        if !scalar_below_l(&signature[32..]) || !signature_point_ok(signature) {
            return false;
        }
        let Ok(verifying_key) = VerifyingKey::from_bytes(key) else {
            return false;
        };
        if verifying_key.is_weak() {
            return false;
        }
        let Ok(parsed) = Signature::from_slice(signature) else {
            return false;
        };
        verifying.push(verifying_key);
        sigs.push(parsed);
    }
    if verify_batch(messages, &sigs, &verifying).is_ok() {
        return true;
    }
    keys.iter()
        .zip(messages.iter().zip(signatures.iter()))
        .all(|(key, (message, signature))| verify_one(key, message, signature))
}

fn signature_point_ok(signature: &[u8; 64]) -> bool {
    let mut point = [0u8; 32];
    point.copy_from_slice(&signature[..32]);
    public_key_ok(&point)
}

fn verify_one(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    if !scalar_below_l(&signature[32..]) {
        return false;
    }
    let Ok(key) = VerifyingKey::from_bytes(public_key) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(signature) else {
        return false;
    };
    key.verify_strict(message, &sig).is_ok()
}

fn inspect_public_key(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() != 32 {
        return Some("bad_length");
    }
    match decompress(bytes) {
        Err(reason) => Some(reason),
        Ok(point) if is_small_order(&point) => Some("small_order"),
        Ok(_) => None,
    }
}

fn inspect_signature(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() != 64 {
        return Some("bad_length");
    }
    if let Err(reason) = decompress(&bytes[..32]) {
        return Some(reason);
    }
    if !scalar_below_l(&bytes[32..]) {
        return Some("non_canonical");
    }
    None
}

fn scalar_below_l(scalar: &[u8]) -> bool {
    if scalar.len() != 32 {
        return false;
    }
    for index in (0..32).rev() {
        let left = scalar[index];
        let right = L_BYTES[index];
        if left < right {
            return true;
        }
        if left > right {
            return false;
        }
    }
    false
}

fn decompress(bytes: &[u8]) -> Result<Point, &'static str> {
    if bytes.len() != 32 {
        return Err("bad_length");
    }
    let sign = bytes[31] & 0x80;
    let mut y_bytes = bytes.to_vec();
    y_bytes[31] &= 0x7f;
    let y = BigInt::from_bytes_le(Sign::Plus, &y_bytes);
    if y >= *PRIME {
        return Err("non_canonical");
    }
    let y2 = field_mod(&(&y * &y), &PRIME);
    let u = field_mod(&(&y2 - 1), &PRIME);
    let v = field_mod(&(&*CURVE_D * &y2 + 1), &PRIME);
    let Some(mut x) = recover_x(&u, &v) else {
        return Err("not_on_curve");
    };
    if x == BigInt::from(0) && sign != 0 {
        return Err("non_canonical");
    }
    let odd = (&x & BigInt::from(1)) == BigInt::from(1);
    if odd != (sign != 0) {
        x = field_mod(&(-x), &PRIME);
    }
    Ok(Point { x, y })
}

fn recover_x(u: &BigInt, v: &BigInt) -> Option<BigInt> {
    let v3 = mul(v, &mul(v, v));
    let v7 = mul(&mul(&v3, &v3), v);
    let uv7 = mul(u, &v7);
    let exponent = (&*PRIME - 5) / 8;
    let x = mul(&mul(u, &v3), &mod_pow(&uv7, &exponent, &PRIME));
    let vx2 = mul(v, &mul(&x, &x));
    if &vx2 == u {
        return Some(x);
    }
    if vx2 == field_mod(&(-u), &PRIME) {
        let factor = mod_pow(&BigInt::from(2), &((&*PRIME - 1) / 4), &PRIME);
        return Some(mul(&x, &factor));
    }
    None
}

fn is_small_order(point: &Point) -> bool {
    let mut current = Point {
        x: point.x.clone(),
        y: point.y.clone(),
    };
    for _ in 0..3 {
        current = add(&current, &current);
    }
    current.x == BigInt::from(0) && current.y == BigInt::from(1)
}

fn add(left: &Point, right: &Point) -> Point {
    let product = field_mod(&(&left.x * &right.x * &left.y * &right.y), &PRIME);
    let den_x = field_mod(&(BigInt::from(1) + &*CURVE_D * &product), &PRIME);
    let den_y = field_mod(&(BigInt::from(1) - &*CURVE_D * &product), &PRIME);
    let x_num = &left.x * &right.y + &left.y * &right.x;
    let y_num = &left.y * &right.y + &left.x * &right.x;
    Point {
        x: field_mod(&(&x_num * mod_inv(&den_x)), &PRIME),
        y: field_mod(&(&y_num * mod_inv(&den_y)), &PRIME),
    }
}

fn mul(left: &BigInt, right: &BigInt) -> BigInt {
    field_mod(&(left * right), &PRIME)
}

fn field_mod(value: &BigInt, prime: &BigInt) -> BigInt {
    let mut remainder = value % prime;
    if remainder.sign() == Sign::Minus {
        remainder += prime;
    }
    remainder
}

fn mod_pow(base: &BigInt, exponent: &BigInt, prime: &BigInt) -> BigInt {
    base.modpow(exponent, prime)
}

fn mod_inv(value: &BigInt) -> BigInt {
    mod_pow(value, &(&*PRIME - 2), &PRIME)
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{verify_batch, Signature, VerifyingKey};

    use super::{public_key_ok, verify_many, verify_strict};

    #[test]
    fn batch_rejects_small_order_points_dalek_would_accept() {
        let key = identity();
        let signature = signature_with_point(key);
        let message: &[u8] = b"agent-cert";
        let keys = [key, key, key];
        let messages: [&[u8]; 3] = [message, message, message];
        let signatures = [signature, signature, signature];
        let verifying = keys.map(|item| VerifyingKey::from_bytes(&item).expect("point"));
        let parsed = signatures.map(|item| Signature::from_slice(&item).expect("sig"));
        assert!(
            verify_batch(&messages, &parsed, &verifying).is_ok(),
            "dalek batch accepts this small-order triple"
        );
        assert!(!verify_many(&keys, &messages, &signatures));
        assert!(!verify_strict(&key, message, &signature));
        assert!(!public_key_ok(&key));
        assert!(!public_key_ok(&hex32(
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        )));
        assert!(!public_key_ok(&hex32(
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        )));
    }

    fn identity() -> [u8; 32] {
        let mut bytes = [0u8; 32];
        bytes[0] = 0x01;
        bytes
    }

    fn signature_with_point(point: [u8; 32]) -> [u8; 64] {
        let mut signature = [0u8; 64];
        signature[..32].copy_from_slice(&point);
        signature
    }

    fn hex32(text: &str) -> [u8; 32] {
        let bytes = crate::from_hex(text).expect("hex");
        bytes.as_slice().try_into().expect("32")
    }
}
