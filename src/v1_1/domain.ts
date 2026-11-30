/**
 * Domain-separation tags, size caps, and integer score division for v1.1.
 * DST byte strings include the trailing NUL.
 */

import { utf8 } from "./bytes.js";
import { sha256Bytes } from "./sha2.js";
import { CertificateError } from "./types.js";

export const SURFACE = "v1.1";
export const WIRE_VERSION = 1;

export const SCALE = 1_000_000n;
export const SCORE_MAX_BPS = 10_000;

export const MAX_CERT_BYTES = 4096;
export const MAX_BUNDLE_BYTES = 16384;
export const MAX_CBOR_DEPTH = 16;
export const MAX_CAPABILITIES = 32;
export const MAX_PRODUCTS = 64;
export const MAX_DELEGATION_HOPS = 4;
export const MAX_CHAIN_CERTS = MAX_DELEGATION_HOPS + 1;
export const SALT_BYTES = 32;
export const DIGEST_BYTES = 32;

export const DST_CERT = utf8("agent-cert:v1.1:cert\0");
export const DST_DELEGATION = utf8("agent-cert:v1.1:delegation\0");
export const DST_REVOCATION_ROOT = utf8("agent-cert:v1.1:revocation-root\0");
export const DST_ACTION = utf8("agent-exchange:v1:action\0");
export const DST_AGENT_ID = utf8("agent-cert:v1.1:agent-id\0");
export const DST_SWARM_ID = utf8("agent-cert:v1.1:swarm-id\0");

const TOKEN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/;

export function sha256(parts: readonly Uint8Array[]): Uint8Array {
	let length = 0;
	for (const part of parts) {
		length += part.length;
	}
	const data = new Uint8Array(length);
	let offset = 0;
	for (const part of parts) {
		data.set(part, offset);
		offset += part.length;
	}
	return sha256Bytes(data);
}

export function agentId(agentPublicKey: Uint8Array): Uint8Array {
	return sha256([DST_AGENT_ID, agentPublicKey]);
}

export function tdiv(numerator: bigint, denominator: bigint): bigint {
	if (denominator === 0n) {
		throw new CertificateError("invalid_input", "tdiv denominator is zero");
	}
	return numerator / denominator;
}

export function behaviorScoreBps(passed: number, total: number): number {
	if (
		!Number.isInteger(passed) ||
		!Number.isInteger(total) ||
		total < 1 ||
		passed < 0 ||
		passed > total
	) {
		throw new CertificateError(
			"invalid_input",
			"behavior score requires 0 <= passed <= total and total >= 1",
		);
	}
	return Number(tdiv(BigInt(passed) * BigInt(SCORE_MAX_BPS), BigInt(total)));
}

export function isToken(value: string): boolean {
	return TOKEN.test(value);
}

export function assertToken(value: string, label: string): void {
	if (!isToken(value)) {
		throw new CertificateError(
			"invalid_input",
			`${label} must match ${TOKEN.source}`,
		);
	}
}

export function normalizeTokenList(
	values: readonly string[],
	label: string,
	max: number,
): string[] {
	const unique = new Set<string>();
	for (const value of values) {
		assertToken(value, label);
		unique.add(value);
	}
	if (unique.size > max) {
		throw new CertificateError(
			"invalid_input",
			`${label} exceeds ${max} entries`,
		);
	}
	return [...unique].sort();
}

export function asUint64(value: bigint | number, label: string): bigint {
	const parsed = asInteger(value, label);
	if (parsed < 0n || parsed >= 2n ** 64n) {
		throw new CertificateError("invalid_input", `${label} must fit in u64`);
	}
	return parsed;
}

export function asInteger(value: bigint | number, label: string): bigint {
	if (typeof value === "bigint") {
		return value;
	}
	if (!Number.isInteger(value) || !Number.isSafeInteger(value)) {
		throw new CertificateError("invalid_input", `${label} must be an integer`);
	}
	return BigInt(value);
}
