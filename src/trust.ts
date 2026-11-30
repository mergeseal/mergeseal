/**
 * Offline org trust root. A versioned local file lists signing keys as
 * active or retired. A retired key carries the cutoff timestamp.
 * Nothing in this module contacts a network.
 */

import { parseEd25519PublicKey } from "./v1_1/didkey.js";
import { isToken, sha256 } from "./v1_1/domain.js";
import type { IssuerKeyset } from "./v1_1/types.js";
import { assertNever, CertificateError } from "./v1_1/types.js";

export type ActiveTrustKey = {
	readonly issuerId: string;
	readonly keyId: string;
	readonly publicKey: Uint8Array;
	readonly status: "active";
};

export type RetiredTrustKey = {
	readonly issuerId: string;
	readonly keyId: string;
	readonly publicKey: Uint8Array;
	readonly status: "retired";
	readonly retiredAtMs: bigint;
};

export type TrustKey = ActiveTrustKey | RetiredTrustKey;

export type TrustRoot = {
	readonly version: 1;
	readonly keys: readonly TrustKey[];
	readonly digest: Uint8Array;
};

export function parseTrustRoot(bytes: Uint8Array): TrustRoot {
	let parsed: unknown;
	try {
		parsed = JSON.parse(Buffer.from(bytes).toString("utf8")) as unknown;
	} catch {
		throw new CertificateError("invalid_input", "trust root is not JSON");
	}
	if (!isRecord(parsed)) {
		throw new CertificateError("invalid_input", "trust root must be an object");
	}
	const extra = unknownFields(parsed, ["version", "keys"]);
	if (extra !== undefined) {
		throw new CertificateError(
			"invalid_input",
			`trust root field ${extra} is not allowed`,
		);
	}
	if (parsed.version !== 1) {
		throw new CertificateError("invalid_input", "trust root version must be 1");
	}
	if (!Array.isArray(parsed.keys) || parsed.keys.length < 1) {
		throw new CertificateError(
			"invalid_input",
			"trust root needs a signing key",
		);
	}
	if (parsed.keys.length > 32) {
		throw new CertificateError("invalid_input", "trust root has too many keys");
	}
	const keys = parsed.keys.map((item) => readKey(item));
	for (let index = 1; index < keys.length; index += 1) {
		const previous = keys[index - 1];
		const current = keys[index];
		if (previous === undefined || current === undefined) {
			continue;
		}
		if (compareKeys(previous, current) >= 0) {
			throw new CertificateError(
				"invalid_input",
				"trust root keys must be sorted and unique",
			);
		}
	}
	return { version: 1, keys, digest: sha256([bytes]) };
}

export function issuersFromTrust(trust: TrustRoot): IssuerKeyset[] {
	const groups = new Map<string, { kid: string; publicKey: Uint8Array }[]>();
	for (const key of trust.keys) {
		const list = groups.get(key.issuerId) ?? [];
		list.push({ kid: key.keyId, publicKey: key.publicKey });
		groups.set(key.issuerId, list);
	}
	return [...groups.entries()].map(([issuerId, keys]) => ({
		issuerId,
		keys,
	}));
}

/**
 * A retired key verifies a commit issued strictly before `retiredAtMs`
 * and rejects a commit issued at or after that cutoff. An active key
 * has no cutoff.
 */
export function trustAllows(
	trust: TrustRoot,
	issuerId: string,
	keyId: string,
	issuedAtMs: bigint,
): boolean {
	const key = trust.keys.find(
		(item) => item.issuerId === issuerId && item.keyId === keyId,
	);
	if (key === undefined) {
		return false;
	}
	switch (key.status) {
		case "active":
			return true;
		case "retired":
			return issuedAtMs < key.retiredAtMs;
		default:
			return assertNever(key);
	}
}

function readKey(value: unknown): TrustKey {
	if (!isRecord(value)) {
		throw new CertificateError("invalid_input", "trust key must be an object");
	}
	const extra = unknownFields(value, [
		"issuerId",
		"keyId",
		"publicKey",
		"status",
		"retiredAtMs",
	]);
	if (extra !== undefined) {
		throw new CertificateError(
			"invalid_input",
			`trust key field ${extra} is not allowed`,
		);
	}
	const issuerId = value.issuerId;
	const keyId = value.keyId;
	const publicKey = readPublicKey(value.publicKey);
	if (
		typeof issuerId !== "string" ||
		typeof keyId !== "string" ||
		publicKey === undefined ||
		!isToken(issuerId) ||
		!isToken(keyId)
	) {
		throw new CertificateError(
			"invalid_input",
			"trust key identity is invalid",
		);
	}
	if (value.status === "active") {
		if (value.retiredAtMs !== undefined) {
			throw new CertificateError(
				"invalid_input",
				"an active key has no retirement timestamp",
			);
		}
		return { issuerId, keyId, publicKey, status: "active" };
	}
	if (value.status === "retired") {
		const retiredAtMs = readTime(value.retiredAtMs);
		if (retiredAtMs === undefined) {
			throw new CertificateError(
				"invalid_input",
				"a retired key needs retiredAtMs",
			);
		}
		return { issuerId, keyId, publicKey, status: "retired", retiredAtMs };
	}
	throw new CertificateError(
		"invalid_input",
		"trust key status must be active or retired",
	);
}

function readPublicKey(value: unknown): Uint8Array | undefined {
	if (typeof value !== "string") {
		return undefined;
	}
	return parseEd25519PublicKey(value);
}

function readTime(value: unknown): bigint | undefined {
	if (typeof value === "number") {
		if (!Number.isSafeInteger(value) || value < 0) {
			return undefined;
		}
		return BigInt(value);
	}
	if (typeof value !== "string" || !/^\d+$/.test(value)) {
		return undefined;
	}
	const parsed = BigInt(value);
	if (parsed >= 2n ** 64n) {
		return undefined;
	}
	return parsed;
}

function compareKeys(left: TrustKey, right: TrustKey): number {
	if (left.issuerId < right.issuerId) {
		return -1;
	}
	if (left.issuerId > right.issuerId) {
		return 1;
	}
	if (left.keyId < right.keyId) {
		return -1;
	}
	if (left.keyId > right.keyId) {
		return 1;
	}
	return 0;
}

function unknownFields(
	value: Record<string, unknown>,
	allowed: readonly string[],
): string | undefined {
	const permit = new Set(allowed);
	for (const key of Object.keys(value)) {
		if (!permit.has(key)) {
			return key;
		}
	}
	return undefined;
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}
