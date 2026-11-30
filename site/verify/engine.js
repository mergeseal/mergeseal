/**
 * Browser binding for mergeseal-wasm.
 * `portable_verify` takes `token now_ms public_key_hex` and returns the
 * same status word as `verify_compact_line`. Bit positions match
 * crates/mergeseal/src/compact.rs.
 */

import { readDisplay } from "./decode.js";

const BIT_PARSED = 1 << 0;
const BIT_BUDGET = 1 << 1;
const BIT_ONE_SEAL = 1 << 2;
const BIT_BARE = 1 << 3;
const BIT_TRUST = 1 << 4;
const BIT_SEAL = 1 << 5;
const BIT_FRESH = 1 << 6;
const BIT_STALE = 1 << 7;
const BIT_EXPIRED = 1 << 8;
const BIT_TIMES = 1 << 9;
const PASS_MASK =
	BIT_PARSED |
	BIT_BUDGET |
	BIT_ONE_SEAL |
	BIT_BARE |
	BIT_TRUST |
	BIT_SEAL |
	BIT_FRESH |
	BIT_TIMES;

export async function createVerifier(wasmBytes) {
	const loaded = await WebAssembly.instantiate(wasmBytes, {});
	const exports = loaded.instance.exports;
	const memory = exports.memory;
	const portableInputPtr = exports.portable_input_ptr;
	const portableInputCap = exports.portable_input_cap;
	const portableVerify = exports.portable_verify;
	if (
		!(memory instanceof WebAssembly.Memory) ||
		typeof portableInputPtr !== "function" ||
		typeof portableInputCap !== "function" ||
		typeof portableVerify !== "function"
	) {
		throw new Error("mergeseal-wasm is missing portable_verify");
	}
	return {
		verify(input) {
			const encoded = new TextEncoder().encode(lineOf(input));
			const cap = portableInputCap();
			let status = 0;
			if (encoded.length <= cap) {
				const pointer = portableInputPtr();
				new Uint8Array(memory.buffer).set(encoded, pointer);
				status = portableVerify(encoded.length);
			} else {
				status = portableVerify(encoded.length);
			}
			return verdictOf(status, input.token, input.nowMs);
		},
	};
}

function lineOf(input) {
	return `${input.token.trim()} ${input.nowMs.trim()} ${input.publicKey.trim().toLowerCase()}`;
}

function verdictOf(status, token, nowMs) {
	const display = readDisplay(token);
	return {
		ok: passes(status),
		tier: display?.tier ?? null,
		checks: checksFrom(status),
		timestamp: {
			nowMs: parseNow(nowMs),
			issuedAtMs: jsonInt(display?.issuedAtMs),
			freshUntilMs: jsonInt(display?.freshUntilMs),
			expiresAtMs: jsonInt(display?.expiresAtMs),
		},
		bytes: display?.bytes ?? null,
	};
}

function passes(status) {
	return (
		(status & PASS_MASK) === PASS_MASK &&
		(status & (BIT_STALE | BIT_EXPIRED)) === 0
	);
}

function checksFrom(status) {
	return {
		parsed: bit(status, BIT_PARSED),
		budget: bit(status, BIT_BUDGET),
		oneSeal: bit(status, BIT_ONE_SEAL),
		bare: bit(status, BIT_BARE),
		trust: bit(status, BIT_TRUST),
		seal: bit(status, BIT_SEAL),
		fresh: bit(status, BIT_FRESH),
		stale: bit(status, BIT_STALE),
		expired: bit(status, BIT_EXPIRED),
		times: bit(status, BIT_TIMES),
	};
}

function bit(status, flag) {
	return (status & flag) !== 0;
}

function parseNow(text) {
	const trimmed = text.trim();
	if (!/^\d+$/.test(trimmed) || trimmed.length > 16) {
		return null;
	}
	const value = Number(trimmed);
	if (!Number.isSafeInteger(value)) {
		return null;
	}
	return value;
}

function jsonInt(value) {
	if (value === undefined || value === null) {
		return null;
	}
	if (value > BigInt(Number.MAX_SAFE_INTEGER)) {
		return null;
	}
	return Number(value);
}
