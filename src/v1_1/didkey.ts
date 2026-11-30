/**
 * Ed25519 `did:key` (multibase `z`, base58btc, multicodec `0xed 0x01`).
 * A valid key is `did:key:z6Mk` plus the rest of a 56-character identifier.
 * The check is length, prefix, alphabet, codec, and a canonical re-encode.
 */

import { base64UrlDecodeStrict } from "./b64.js";
import { fromHex } from "./bytes.js";
import { CertificateError } from "./types.js";

const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const MULTICODEC = [0xed, 0x01] as const;
const DID_KEY_MARK = "did:key:z";
export const DID_KEY_PREFIX = "did:key:z6Mk";
export const DID_KEY_LENGTH = 56;
const BODY_LENGTH = DID_KEY_LENGTH - DID_KEY_MARK.length;

const INDEX = new Map<string, number>(
	[...ALPHABET].map((symbol, index) => [symbol, index]),
);

export function formatDidKey(publicKey: Uint8Array): string {
	if (publicKey.length !== 32) {
		throw new CertificateError(
			"invalid_input",
			"Ed25519 public key must be 32 bytes",
		);
	}
	const prefixed = new Uint8Array(34);
	prefixed[0] = MULTICODEC[0];
	prefixed[1] = MULTICODEC[1];
	prefixed.set(publicKey, 2);
	const text = `${DID_KEY_MARK}${encodeBase58(prefixed)}`;
	if (text.length !== DID_KEY_LENGTH || !text.startsWith(DID_KEY_PREFIX)) {
		throw new CertificateError(
			"invalid_input",
			"Ed25519 did:key encoding failed",
		);
	}
	return text;
}

export function parseDidKey(text: string): Uint8Array | undefined {
	if (text.length !== DID_KEY_LENGTH || !text.startsWith(DID_KEY_PREFIX)) {
		return undefined;
	}
	const body = text.slice(DID_KEY_MARK.length);
	if (body.length !== BODY_LENGTH || !isBase58(body)) {
		return undefined;
	}
	const decoded = decodeBase58(body);
	if (
		decoded === undefined ||
		decoded.length !== 34 ||
		decoded[0] !== MULTICODEC[0] ||
		decoded[1] !== MULTICODEC[1]
	) {
		return undefined;
	}
	if (encodeBase58(decoded) !== body) {
		return undefined;
	}
	return decoded.subarray(2);
}

/**
 * Trust-root form: 64 hex characters or a strict Ed25519 did:key.
 * Base64url is not a trust-root encoding.
 */
export function parseEd25519PublicKey(text: string): Uint8Array | undefined {
	if (text.startsWith("did:key:")) {
		return parseDidKey(text);
	}
	if (!/^[0-9a-fA-F]{64}$/.test(text)) {
		return undefined;
	}
	return fromHex(text.toLowerCase());
}

/**
 * Verifier form: trust-root encodings, plus strict unpadded base64url of 32 bytes.
 * A string that starts with `did:key:` is only accepted as a did:key.
 */
export function readEd25519Key(text: string): Uint8Array | undefined {
	const parsed = parseEd25519PublicKey(text);
	if (parsed !== undefined || text.startsWith("did:key:")) {
		return parsed;
	}
	const raw = base64UrlDecodeStrict(text);
	if (raw === undefined || raw.length !== 32) {
		return undefined;
	}
	return raw;
}

function isBase58(text: string): boolean {
	for (const symbol of text) {
		if (!INDEX.has(symbol)) {
			return false;
		}
	}
	return text.length > 0;
}

function encodeBase58(bytes: Uint8Array): string {
	let zeros = 0;
	while (zeros < bytes.length && bytes[zeros] === 0) {
		zeros += 1;
	}
	const digits = [0];
	for (let index = zeros; index < bytes.length; index += 1) {
		let carry = bytes[index] ?? 0;
		for (let digit = 0; digit < digits.length; digit += 1) {
			carry += (digits[digit] ?? 0) * 256;
			digits[digit] = carry % 58;
			carry = Math.floor(carry / 58);
		}
		while (carry > 0) {
			digits.push(carry % 58);
			carry = Math.floor(carry / 58);
		}
	}
	let out = "1".repeat(zeros);
	for (let index = digits.length - 1; index >= 0; index -= 1) {
		out += ALPHABET[digits[index] ?? 0] ?? "";
	}
	return out;
}

function decodeBase58(text: string): Uint8Array | undefined {
	if (text.length === 0) {
		return undefined;
	}
	let zeros = 0;
	while (zeros < text.length && text[zeros] === "1") {
		zeros += 1;
	}
	const bytes = [0];
	for (let index = zeros; index < text.length; index += 1) {
		const value = INDEX.get(text[index] ?? "");
		if (value === undefined) {
			return undefined;
		}
		let carry = value;
		for (let place = 0; place < bytes.length; place += 1) {
			carry += (bytes[place] ?? 0) * 58;
			bytes[place] = carry & 0xff;
			carry >>= 8;
		}
		while (carry > 0) {
			bytes.push(carry & 0xff);
			carry >>= 8;
		}
	}
	while (bytes.length > 1 && bytes[bytes.length - 1] === 0) {
		bytes.pop();
	}
	const out = new Uint8Array(zeros + bytes.length);
	for (let index = 0; index < bytes.length; index += 1) {
		out[out.length - 1 - index] = bytes[index] ?? 0;
	}
	return out;
}
