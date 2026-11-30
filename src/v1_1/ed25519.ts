/**
 * Strict canonical Ed25519 (RFC 8032).
 * Public keys must be curve points and must not have small order.
 * Signatures must carry a canonical R and a scalar S < L.
 * Signing and verification use integer field arithmetic so the same
 * module runs in Node and in the browser.
 */

import { base64UrlDecodeStrict, base64UrlEncode } from "./b64.js";
import { concat, fromHex } from "./bytes.js";
import { sha512Bytes } from "./sha2.js";
import type { EncodingFailure, KeyPair } from "./types.js";
import { CertificateError } from "./types.js";

const P = 2n ** 255n - 19n;
const L_BYTES = fromHex(
	"edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
);
const D_BYTES = fromHex(
	"a3785913ca4deb75abd841414d0a700098e879777940c78c73fe6f2bee6c0352",
);
const PKCS8_PREFIX = fromHex("302e020100300506032b657004220420");
const L = fieldFromBytes(L_BYTES);
const D = fieldFromBytes(D_BYTES);
const BX =
	15112221349535400772501151409588531511454012693041857206046113283949847762202n;
const BY =
	46316835694926478169428394003475163141307993866256225615783033603165251855960n;

if (D !== mod(-121665n * modInv(121666n))) {
	throw new Error("Ed25519 d constant mismatch");
}

export const PUBLIC_KEY_BYTES = 32;
export const SIGNATURE_BYTES = 64;
export const SEED_BYTES = 32;

export type FastCrypto = {
	sign(privateKey: string, message: Uint8Array): Uint8Array;
	verify(
		publicKey: Uint8Array,
		message: Uint8Array,
		signature: Uint8Array,
	): boolean;
};

let fastCrypto: FastCrypto | undefined;

/**
 * Node can install a native Ed25519 implementation. The pure integer
 * path stays the default so the browser bundle does not import node:crypto.
 * Callers still reject a scalar S that is not below L.
 */
export function installFastCrypto(next: FastCrypto | undefined): void {
	fastCrypto = next;
}

type Point = { readonly x: bigint; readonly y: bigint };
type Ext = {
	readonly x: bigint;
	readonly y: bigint;
	readonly z: bigint;
	readonly t: bigint;
};

const BASE: Ext = { x: BX, y: BY, z: 1n, t: mod(BX * BY) };
const IDENTITY: Ext = { x: 0n, y: 1n, z: 1n, t: 0n };
const D2 = mod(D * 2n);

export function generateKeyPair(): KeyPair {
	const seed = new Uint8Array(SEED_BYTES);
	const webcrypto = globalThis.crypto;
	if (webcrypto === undefined) {
		throw new CertificateError(
			"invalid_input",
			"crypto.getRandomValues is unavailable",
		);
	}
	webcrypto.getRandomValues(seed);
	return keyPairFromSeed(seed);
}

export function keyPairFromSeed(seed: Uint8Array): KeyPair {
	if (seed.length !== SEED_BYTES) {
		throw new CertificateError(
			"invalid_input",
			"Ed25519 seed must be 32 bytes",
		);
	}
	const secret = seed.slice();
	return {
		publicKey: base64UrlEncode(publicFromSeed(secret)),
		privateKey: base64UrlEncode(concat([PKCS8_PREFIX, secret])),
		publicKeyBytes: publicFromSeed(secret),
	};
}

export function publicKeyBytesOf(encodedPrivateKey: string): Uint8Array {
	return publicFromSeed(seedFromPrivateKey(encodedPrivateKey));
}

export function signMessage(
	encodedPrivateKey: string,
	message: Uint8Array,
): Uint8Array {
	if (fastCrypto !== undefined) {
		const signature = fastCrypto.sign(encodedPrivateKey, message);
		if (
			signature.length !== SIGNATURE_BYTES ||
			!scalarBelowL(signature.subarray(32))
		) {
			throw new CertificateError(
				"invalid_input",
				"fast signer returned a non-canonical signature",
			);
		}
		return signature;
	}
	const seed = seedFromPrivateKey(encodedPrivateKey);
	const digest = sha512Bytes(seed);
	const scalar = clamp(digest.subarray(0, 32));
	const prefix = digest.subarray(32);
	const publicKey = encodePoint(scalarmult(scalar, BASE));
	const nonce = modL(leInt(sha512Bytes(concat([prefix, message]))));
	const commitment = encodePoint(scalarmult(nonce, BASE));
	const challenge = modL(
		leInt(sha512Bytes(concat([commitment, publicKey, message]))),
	);
	const signature = new Uint8Array(SIGNATURE_BYTES);
	signature.set(commitment, 0);
	signature.set(leBytes(modL(nonce + challenge * scalar), 32), 32);
	return signature;
}

export function verifyMessage(
	publicKey: Uint8Array,
	message: Uint8Array,
	signature: Uint8Array,
): boolean {
	if (fastCrypto !== undefined) {
		if (
			publicKey.length !== PUBLIC_KEY_BYTES ||
			signature.length !== SIGNATURE_BYTES ||
			!scalarBelowL(signature.subarray(32))
		) {
			return false;
		}
		return fastCrypto.verify(publicKey, message, signature);
	}
	if (inspectPublicKey(publicKey) !== undefined) {
		return false;
	}
	if (inspectSignature(signature) !== undefined) {
		return false;
	}
	const commitment = decompress(signature.subarray(0, 32));
	const agent = decompress(publicKey);
	if (typeof commitment === "string" || typeof agent === "string") {
		return false;
	}
	const scalar = leInt(signature.subarray(32));
	const challenge = modL(
		leInt(sha512Bytes(concat([signature.subarray(0, 32), publicKey, message]))),
	);
	const left = scalarmult(scalar, BASE);
	const right = addExt(toExt(commitment), scalarmult(challenge, toExt(agent)));
	return samePoint(left, right);
}

export function inspectPublicKey(
	bytes: Uint8Array,
): EncodingFailure | undefined {
	if (bytes.length !== PUBLIC_KEY_BYTES) {
		return "bad_length";
	}
	const point = decompress(bytes);
	if (typeof point === "string") {
		return point;
	}
	if (isSmallOrder(point)) {
		return "small_order";
	}
	return undefined;
}

export function inspectSignature(
	bytes: Uint8Array,
): EncodingFailure | undefined {
	if (bytes.length !== SIGNATURE_BYTES) {
		return "bad_length";
	}
	const point = decompress(bytes.subarray(0, 32));
	if (typeof point === "string") {
		return point;
	}
	if (!scalarBelowL(bytes.subarray(32))) {
		return "non_canonical";
	}
	return undefined;
}

export function scalarBelowL(scalar: Uint8Array): boolean {
	if (scalar.length !== 32) {
		return false;
	}
	for (let index = 31; index >= 0; index -= 1) {
		const left = scalar[index] ?? 0;
		const right = L_BYTES[index] ?? 0;
		if (left < right) {
			return true;
		}
		if (left > right) {
			return false;
		}
	}
	return false;
}

function seedFromPrivateKey(encoded: string): Uint8Array {
	const der = base64UrlDecodeStrict(encoded);
	if (der === undefined) {
		throw new CertificateError(
			"invalid_input",
			"privateKey is not valid base64url",
		);
	}
	if (der.length !== PKCS8_PREFIX.length + SEED_BYTES || !prefixMatches(der)) {
		throw new CertificateError(
			"invalid_input",
			"privateKey is not an Ed25519 PKCS8 key",
		);
	}
	return der.subarray(PKCS8_PREFIX.length);
}

function prefixMatches(der: Uint8Array): boolean {
	for (let index = 0; index < PKCS8_PREFIX.length; index += 1) {
		if (der[index] !== PKCS8_PREFIX[index]) {
			return false;
		}
	}
	return true;
}

function publicFromSeed(seed: Uint8Array): Uint8Array {
	const digest = sha512Bytes(seed);
	return encodePoint(scalarmult(clamp(digest.subarray(0, 32)), BASE));
}

function clamp(bytes: Uint8Array): bigint {
	const copy = bytes.slice(0, 32);
	const first = copy[0] ?? 0;
	const last = copy[31] ?? 0;
	copy[0] = first & 248;
	copy[31] = (last & 127) | 64;
	return leInt(copy);
}

function decompress(bytes: Uint8Array): Point | EncodingFailure {
	if (bytes.length !== 32) {
		return "bad_length";
	}
	const sign = (bytes[31] ?? 0) & 0x80;
	const yBytes = bytes.slice();
	const cleared = (yBytes[31] ?? 0) & 0x7f;
	yBytes[31] = cleared;
	const y = fieldFromBytes(yBytes);
	if (y >= P) {
		return "non_canonical";
	}
	const y2 = mod(y * y);
	const u = mod(y2 - 1n);
	const v = mod(D * y2 + 1n);
	const recovered = recoverX(u, v);
	if (recovered === undefined) {
		return "not_on_curve";
	}
	let x = recovered;
	if (x === 0n && sign !== 0) {
		return "non_canonical";
	}
	const odd = (x & 1n) === 1n;
	if (odd !== (sign !== 0)) {
		x = mod(-x);
	}
	return { x, y };
}

function recoverX(u: bigint, v: bigint): bigint | undefined {
	const v3 = mod(v * mod(v * v));
	const v7 = mod(mod(v3 * v3) * v);
	const uv7 = mod(u * v7);
	const x = mod(mod(u * v3) * modPow(uv7, (P - 5n) / 8n));
	const vx2 = mod(v * mod(x * x));
	if (vx2 === u) {
		return x;
	}
	if (vx2 === mod(-u)) {
		return mod(x * modPow(2n, (P - 1n) / 4n));
	}
	return undefined;
}

function isSmallOrder(point: Point): boolean {
	let current = point;
	for (let index = 0; index < 3; index += 1) {
		current = add(current, current);
	}
	return current.x === 0n && current.y === 1n;
}

function add(left: Point, right: Point): Point {
	const product = mod(left.x * right.x * left.y * right.y);
	const denX = mod(1n + D * product);
	const denY = mod(1n - D * product);
	if (denX === 0n || denY === 0n) {
		throw new CertificateError("invalid_input", "Ed25519 addition failed");
	}
	return {
		x: mod((left.x * right.y + left.y * right.x) * modInv(denX)),
		y: mod((left.y * right.y + left.x * right.x) * modInv(denY)),
	};
}

function toExt(point: Point): Ext {
	return { x: point.x, y: point.y, z: 1n, t: mod(point.x * point.y) };
}

function addExt(left: Ext, right: Ext): Ext {
	const a = mod((left.y - left.x) * (right.y - right.x));
	const b = mod((left.y + left.x) * (right.y + right.x));
	const c = mod(left.t * D2 * right.t);
	const d = mod(left.z * 2n * right.z);
	const e = mod(b - a);
	const f = mod(d - c);
	const g = mod(d + c);
	const h = mod(b + a);
	return {
		x: mod(e * f),
		y: mod(g * h),
		z: mod(f * g),
		t: mod(e * h),
	};
}

function scalarmult(scalar: bigint, point: Ext): Ext {
	let result = IDENTITY;
	let addend = point;
	let bits = modL(scalar);
	while (bits > 0n) {
		if ((bits & 1n) === 1n) {
			result = addExt(result, addend);
		}
		addend = addExt(addend, addend);
		bits >>= 1n;
	}
	return result;
}

function encodePoint(point: Ext): Uint8Array {
	const zInv = modInv(point.z);
	const x = mod(point.x * zInv);
	const y = mod(point.y * zInv);
	const out = leBytes(y, 32);
	if ((x & 1n) === 1n) {
		out[31] = (out[31] ?? 0) | 0x80;
	}
	return out;
}

function samePoint(left: Ext, right: Ext): boolean {
	const leftZ = modInv(left.z);
	const rightZ = modInv(right.z);
	return (
		mod(left.x * leftZ) === mod(right.x * rightZ) &&
		mod(left.y * leftZ) === mod(right.y * rightZ)
	);
}

function fieldFromBytes(bytes: Uint8Array): bigint {
	let value = 0n;
	for (let index = bytes.length - 1; index >= 0; index -= 1) {
		value = (value << 8n) | BigInt(bytes[index] ?? 0);
	}
	return value;
}

function leInt(bytes: Uint8Array): bigint {
	return fieldFromBytes(bytes);
}

function leBytes(value: bigint, length: number): Uint8Array {
	const out = new Uint8Array(length);
	let rest = value;
	for (let index = 0; index < length; index += 1) {
		out[index] = Number(rest & 0xffn);
		rest >>= 8n;
	}
	return out;
}

function mod(value: bigint): bigint {
	const remainder = value % P;
	return remainder >= 0n ? remainder : remainder + P;
}

function modL(value: bigint): bigint {
	const remainder = value % L;
	return remainder >= 0n ? remainder : remainder + L;
}

function modPow(base: bigint, exponent: bigint): bigint {
	let result = 1n;
	let factor = mod(base);
	let remaining = exponent;
	while (remaining > 0n) {
		if ((remaining & 1n) === 1n) {
			result = mod(result * factor);
		}
		factor = mod(factor * factor);
		remaining >>= 1n;
	}
	return result;
}

function modInv(value: bigint): bigint {
	return modPow(value, P - 2n);
}
