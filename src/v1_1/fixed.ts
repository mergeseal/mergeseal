/**
 * Fixed-point USD and notional amounts.
 * SCALE = 1_000_000. Values that fit in i64 are a single CBOR integer.
 * Wider values are lossless i128 limbs [hi: i64, lo: u64].
 */

import { asUint, type Cbor, cArray, cInt } from "./cbor.js";
import { CertificateError } from "./types.js";

export const I64_MIN = -(2n ** 63n);
export const I64_MAX = 2n ** 63n - 1n;
export const I128_MIN = -(2n ** 127n);
export const I128_MAX = 2n ** 127n - 1n;
const U64 = 2n ** 64n;

export type I128Limbs = {
	readonly hi: bigint;
	readonly lo: bigint;
};

export function splitI128(value: bigint): I128Limbs {
	if (value < I128_MIN || value > I128_MAX) {
		throw new CertificateError("invalid_input", "amount exceeds i128");
	}
	const bits = value < 0n ? value + 2n ** 128n : value;
	const lo = bits & (U64 - 1n);
	let hi = bits >> 64n;
	if (hi >= 2n ** 63n) {
		hi -= U64;
	}
	return { hi, lo };
}

export function joinI128(limbs: I128Limbs): bigint {
	if (limbs.hi < I64_MIN || limbs.hi > I64_MAX) {
		throw new CertificateError("invalid_input", "i128 hi must fit in i64");
	}
	if (limbs.lo < 0n || limbs.lo >= U64) {
		throw new CertificateError("invalid_input", "i128 lo must fit in u64");
	}
	const value = limbs.hi * U64 + limbs.lo;
	if (value < I128_MIN || value > I128_MAX) {
		throw new CertificateError("invalid_input", "amount exceeds i128");
	}
	return value;
}

export function encodeFixed(value: bigint): Cbor {
	if (value >= I64_MIN && value <= I64_MAX) {
		return cInt(value);
	}
	const limbs = splitI128(value);
	return cArray([cInt(limbs.hi), cInt(limbs.lo)]);
}

export function decodeFixed(value: Cbor): bigint | undefined {
	if (value.type === "int") {
		if (value.value < I64_MIN || value.value > I64_MAX) {
			return undefined;
		}
		return value.value;
	}
	if (value.type !== "array" || value.value.length !== 2) {
		return undefined;
	}
	const hiValue = value.value[0];
	const loValue = value.value[1];
	if (hiValue === undefined || hiValue.type !== "int") {
		return undefined;
	}
	const lo = asUint(loValue);
	if (lo === undefined || hiValue.value < I64_MIN || hiValue.value > I64_MAX) {
		return undefined;
	}
	let joined: bigint;
	try {
		joined = joinI128({ hi: hiValue.value, lo });
	} catch {
		return undefined;
	}
	if (joined >= I64_MIN && joined <= I64_MAX) {
		return undefined;
	}
	return joined;
}
