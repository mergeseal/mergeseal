/**
 * Status registry. A row is an id, a subject, an issued time, the latest
 * undo, a freshness pin, and trusted key ids. Code, prompts, diffs, and
 * claim values are rejected before they are stored.
 */

import { bytesEqual, fromHex, toHex } from "../v1_1/bytes.js";
import { isToken } from "../v1_1/domain.js";
import type { NativeUndo } from "./cert.js";
import {
	CERT_ID_BYTES,
	DIGEST_BYTES,
	forbiddenContent,
	forbiddenKey,
	isGradeKey,
	KID_BYTES,
	MAX_STACKS,
	MAX_TRUSTED_KEYS,
	NativeError,
	SUBJECT_BYTES,
	type UndoReason,
} from "./domain.js";

export type StatusRow = {
	readonly id: Uint8Array;
	/** Full SHA-256 before the 16-byte wire id. Absent on rows written before this field. */
	readonly digest?: Uint8Array;
	readonly subject: Uint8Array;
	readonly issuedAtMs: bigint;
	readonly freshnessPinMs: bigint;
	readonly trustedKeyIds: readonly Uint8Array[];
	readonly undo?: NativeUndo;
};

export type SuiteRow = {
	readonly stackId: string;
	readonly suiteId: string;
	readonly testedAtMs: bigint;
	readonly certId: Uint8Array;
	readonly subject: Uint8Array;
};

export type Registry = {
	submitStatus(payload: unknown): StatusRow;
	readStatus(id: Uint8Array): StatusRow | undefined;
	readStatusByDigest(digest: Uint8Array): StatusRow | undefined;
	submitSuite(payload: unknown): SuiteRow;
	readSuites(subject: Uint8Array): readonly SuiteRow[];
	setOptIn(subject: Uint8Array, stacks: readonly string[]): void;
	optInOf(subject: Uint8Array): readonly string[];
};

const STATUS_KEYS = new Set([
	"id",
	"digest",
	"subject",
	"issuedAtMs",
	"undo",
	"freshnessPinMs",
	"trustedKeyIds",
]);
const UNDO_KEYS = new Set(["replaces", "reason", "atMs"]);
const SUITE_KEYS = new Set([
	"stackId",
	"suiteId",
	"testedAtMs",
	"certId",
	"subject",
]);

export function createRegistry(): Registry {
	const byDigest = new Map<string, StatusRow>();
	const legacy = new Map<string, StatusRow>();
	const suites = new Map<string, SuiteRow>();
	const optIn = new Map<string, readonly string[]>();
	function rowsForPrefix(id: Uint8Array): StatusRow[] {
		const rows: StatusRow[] = [];
		const old = legacy.get(toHex(id));
		if (old !== undefined) {
			rows.push(old);
		}
		for (const row of byDigest.values()) {
			if (bytesEqual(row.id, id)) {
				rows.push(row);
			}
		}
		return rows;
	}
	function remember(row: StatusRow): StatusRow {
		const stored = copyStatus(row);
		if (stored.digest === undefined) {
			legacy.set(toHex(stored.id), stored);
		} else {
			byDigest.set(toHex(stored.digest), stored);
		}
		return copyStatus(stored);
	}
	return {
		submitStatus(payload: unknown): StatusRow {
			const row = ingestStatus(payload);
			if (row.undo !== undefined && row.undo.atMs < row.issuedAtMs) {
				throw new NativeError("invalid", "undo at_ms is before issued_at_ms");
			}
			if (row.digest !== undefined) {
				const existing = byDigest.get(toHex(row.digest));
				if (existing !== undefined) {
					assertCanUpdate(existing, row);
					return remember(row);
				}
				const old = legacy.get(toHex(row.id));
				if (
					old !== undefined &&
					bytesEqual(old.subject, row.subject) &&
					old.issuedAtMs === row.issuedAtMs
				) {
					assertCanUpdate(old, row);
					legacy.delete(toHex(row.id));
					return remember(row);
				}
				return remember(row);
			}
			const matches = rowsForPrefix(row.id);
			if (matches.length > 1) {
				throw new NativeError("invalid", "cert id is ambiguous");
			}
			const existing = matches[0];
			if (existing === undefined) {
				return remember(row);
			}
			assertCanUpdate(existing, row);
			return remember(
				existing.digest === undefined
					? row
					: { ...row, digest: existing.digest },
			);
		},
		readStatus(id: Uint8Array): StatusRow | undefined {
			if (id.length !== CERT_ID_BYTES) {
				return undefined;
			}
			const matches = rowsForPrefix(id);
			if (matches.length !== 1) {
				return undefined;
			}
			const row = matches[0];
			return row === undefined ? undefined : copyStatus(row);
		},
		readStatusByDigest(digest: Uint8Array): StatusRow | undefined {
			if (digest.length !== DIGEST_BYTES) {
				return undefined;
			}
			const exact = byDigest.get(toHex(digest));
			if (exact !== undefined) {
				return copyStatus(exact);
			}
			const matches = rowsForPrefix(digest.subarray(0, CERT_ID_BYTES));
			if (matches.length !== 1) {
				return undefined;
			}
			const only = matches[0];
			if (only === undefined || only.digest !== undefined) {
				return undefined;
			}
			return copyStatus(only);
		},
		submitSuite(payload: unknown): SuiteRow {
			const row = ingestSuite(payload);
			const key = `${toHex(row.subject)}\0${row.stackId}`;
			const existing = suites.get(key);
			if (existing !== undefined && row.testedAtMs < existing.testedAtMs) {
				throw new NativeError(
					"invalid",
					"suite timestamp cannot move backward",
				);
			}
			if (existing !== undefined && row.testedAtMs === existing.testedAtMs) {
				if (
					row.suiteId !== existing.suiteId ||
					!bytesEqual(row.certId, existing.certId)
				) {
					throw new NativeError("invalid", "suite row conflicts");
				}
			}
			const count = [...suites.keys()].filter((item) =>
				item.startsWith(`${toHex(row.subject)}\0`),
			).length;
			if (existing === undefined && count >= MAX_STACKS) {
				throw new NativeError("invalid", "too many stacks");
			}
			const stored = copySuite(row);
			suites.set(key, stored);
			return copySuite(stored);
		},
		readSuites(subject: Uint8Array): readonly SuiteRow[] {
			const prefix = `${toHex(subject)}\0`;
			const rows: SuiteRow[] = [];
			for (const [key, row] of suites) {
				if (key.startsWith(prefix)) {
					rows.push(copySuite(row));
				}
			}
			rows.sort((left, right) => (left.stackId < right.stackId ? -1 : 1));
			return rows;
		},
		setOptIn(subject: Uint8Array, stacks: readonly string[]): void {
			if (subject.length !== SUBJECT_BYTES) {
				throw new NativeError("invalid", "subject must be 32 bytes");
			}
			const unique = [...new Set(stacks)];
			if (unique.length !== stacks.length || unique.length > MAX_STACKS) {
				throw new NativeError("invalid", "opt-in stacks must be a short set");
			}
			for (const stack of unique) {
				if (!isToken(stack)) {
					throw new NativeError("invalid", "stack id must be a token");
				}
			}
			optIn.set(toHex(subject), unique);
		},
		optInOf(subject: Uint8Array): readonly string[] {
			return optIn.get(toHex(subject)) ?? [];
		},
	};
}

export function ingestStatus(payload: unknown): StatusRow {
	rejectForbidden(payload, false);
	if (!isRecord(payload)) {
		throw new NativeError("invalid", "status payload must be an object");
	}
	for (const key of Object.keys(payload)) {
		if (!STATUS_KEYS.has(key)) {
			throw new NativeError("invalid", `unknown status field ${key}`);
		}
	}
	const id = parseHex(payload.id, CERT_ID_BYTES, "id");
	const digest =
		payload.digest === undefined
			? undefined
			: parseHex(payload.digest, DIGEST_BYTES, "digest");
	if (
		digest !== undefined &&
		!bytesEqual(digest.subarray(0, CERT_ID_BYTES), id)
	) {
		throw new NativeError("invalid", "digest prefix must equal the cert id");
	}
	const subject = parseHex(payload.subject, SUBJECT_BYTES, "subject");
	const issuedAtMs = parseUint(payload.issuedAtMs, "issuedAtMs");
	const freshnessPinMs = parseUint(payload.freshnessPinMs, "freshnessPinMs");
	const trustedKeyIds = parseKeyIds(payload.trustedKeyIds);
	const undo = parseUndo(payload.undo, id);
	return {
		id,
		...(digest === undefined ? {} : { digest }),
		subject,
		issuedAtMs,
		freshnessPinMs,
		trustedKeyIds,
		...(undo === undefined ? {} : { undo }),
	};
}

function assertCanUpdate(existing: StatusRow, row: StatusRow): void {
	if (
		!bytesEqual(existing.subject, row.subject) ||
		existing.issuedAtMs !== row.issuedAtMs
	) {
		throw new NativeError("invalid", "status identity is immutable");
	}
	if (row.freshnessPinMs < existing.freshnessPinMs) {
		throw new NativeError("invalid", "freshness pin cannot move backward");
	}
	if (
		existing.undo !== undefined &&
		(row.undo === undefined || row.undo.atMs < existing.undo.atMs)
	) {
		throw new NativeError("invalid", "undo cannot move backward");
	}
}

export function ingestSuite(payload: unknown): SuiteRow {
	rejectForbidden(payload, true);
	if (!isRecord(payload)) {
		throw new NativeError("invalid", "suite payload must be an object");
	}
	for (const key of Object.keys(payload)) {
		if (!SUITE_KEYS.has(key)) {
			throw new NativeError("invalid", `unknown suite field ${key}`);
		}
	}
	const stackId = parseToken(payload.stackId, "stackId");
	const suiteId = parseToken(payload.suiteId, "suiteId");
	const testedAtMs = parseUint(payload.testedAtMs, "testedAtMs");
	const certId = parseHex(payload.certId, CERT_ID_BYTES, "certId");
	const subject = parseHex(payload.subject, SUBJECT_BYTES, "subject");
	return { stackId, suiteId, testedAtMs, certId, subject };
}

export function loadRegistry(payload: unknown): Registry {
	rejectForbidden(payload, true);
	if (!isRecord(payload)) {
		throw new NativeError("invalid", "registry file must be an object");
	}
	for (const key of Object.keys(payload)) {
		if (key !== "status" && key !== "suites" && key !== "optIn") {
			throw new NativeError("invalid", `unknown registry field ${key}`);
		}
	}
	const registry = createRegistry();
	const status = payload.status ?? [];
	const suites = payload.suites ?? [];
	const optIn = payload.optIn ?? [];
	if (
		!Array.isArray(status) ||
		!Array.isArray(suites) ||
		!Array.isArray(optIn)
	) {
		throw new NativeError("invalid", "registry lists must be arrays");
	}
	for (const row of status) {
		registry.submitStatus(row);
	}
	for (const row of suites) {
		registry.submitSuite(row);
	}
	for (const entry of optIn) {
		if (!isRecord(entry)) {
			throw new NativeError("invalid", "opt-in entry must be an object");
		}
		const subject = parseHex(entry.subject, SUBJECT_BYTES, "subject");
		if (!Array.isArray(entry.stacks)) {
			throw new NativeError("invalid", "opt-in stacks must be an array");
		}
		const stacks: string[] = [];
		for (const stack of entry.stacks) {
			stacks.push(parseToken(stack, "stack"));
		}
		registry.setOptIn(subject, stacks);
	}
	return registry;
}

function rejectForbidden(value: unknown, grades: boolean): void {
	if (Array.isArray(value)) {
		for (const item of value) {
			rejectForbidden(item, grades);
		}
		return;
	}
	if (typeof value === "string") {
		const kind = forbiddenContent(value);
		if (kind !== undefined) {
			throw new NativeError("forbidden", `payload contains ${kind}`, kind);
		}
		return;
	}
	if (!isRecord(value)) {
		return;
	}
	for (const key of Object.keys(value)) {
		const kind = forbiddenKey(key);
		if (kind !== undefined) {
			throw new NativeError("forbidden", `payload contains ${kind}`, kind);
		}
		if (grades && isGradeKey(key)) {
			throw new NativeError(
				"forbidden",
				"suite tier is derived, not stored",
				"grade",
			);
		}
		rejectForbidden(value[key], grades);
	}
}

function parseUndo(value: unknown, id: Uint8Array): NativeUndo | undefined {
	if (value === undefined) {
		return undefined;
	}
	if (!isRecord(value)) {
		throw new NativeError("invalid", "undo must be an object");
	}
	for (const key of Object.keys(value)) {
		if (!UNDO_KEYS.has(key)) {
			throw new NativeError("invalid", `unknown undo field ${key}`);
		}
	}
	const replaces = parseHex(value.replaces, CERT_ID_BYTES, "replaces");
	if (!bytesEqual(replaces, id)) {
		throw new NativeError("invalid", "undo replaces must equal the cert id");
	}
	const reason = parseReason(value.reason);
	const atMs = parseUint(value.atMs, "atMs");
	return { replaces, reason, atMs };
}

function parseReason(value: unknown): UndoReason {
	const reason = typeof value === "number" ? value : Number(value);
	switch (reason) {
		case 1:
			return 1;
		case 2:
			return 2;
		case 3:
			return 3;
		default:
			throw new NativeError("invalid", "undo reason must be 1, 2, or 3");
	}
}

function parseKeyIds(value: unknown): Uint8Array[] {
	if (value === undefined) {
		return [];
	}
	if (!Array.isArray(value)) {
		throw new NativeError("invalid", "trustedKeyIds must be an array");
	}
	if (value.length > MAX_TRUSTED_KEYS) {
		throw new NativeError("invalid", "too many trusted keys");
	}
	const keys = value.map((item) => parseHex(item, KID_BYTES, "trustedKeyIds"));
	const seen = new Set<string>();
	for (const key of keys) {
		const hex = toHex(key);
		if (seen.has(hex)) {
			throw new NativeError("invalid", "duplicate trusted key id");
		}
		seen.add(hex);
	}
	keys.sort((left, right) => (toHex(left) < toHex(right) ? -1 : 1));
	return keys;
}

function parseHex(value: unknown, width: number, label: string): Uint8Array {
	if (typeof value !== "string") {
		throw new NativeError("invalid", `${label} must be hex`);
	}
	const kind = forbiddenContent(value);
	if (kind !== undefined) {
		throw new NativeError("forbidden", `payload contains ${kind}`, kind);
	}
	if (!/^[0-9a-f]+$/.test(value) || value.length !== width * 2) {
		throw new NativeError("invalid", `${label} must be ${width} bytes`);
	}
	return fromHex(value);
}

function parseUint(value: unknown, label: string): bigint {
	if (typeof value === "bigint") {
		if (value < 0n) {
			throw new NativeError("invalid", `${label} must be an unsigned integer`);
		}
		return value;
	}
	if (typeof value === "number") {
		if (!Number.isSafeInteger(value) || value < 0) {
			throw new NativeError("invalid", `${label} must be an unsigned integer`);
		}
		return BigInt(value);
	}
	if (typeof value === "string" && /^\d+$/.test(value)) {
		return BigInt(value);
	}
	throw new NativeError("invalid", `${label} must be an unsigned integer`);
}

function parseToken(value: unknown, label: string): string {
	if (typeof value !== "string" || !isToken(value)) {
		throw new NativeError("invalid", `${label} must be a token`);
	}
	const kind = forbiddenContent(value);
	if (kind !== undefined) {
		throw new NativeError("forbidden", `payload contains ${kind}`, kind);
	}
	return value;
}

function copyStatus(row: StatusRow): StatusRow {
	return {
		id: row.id.slice(),
		...(row.digest === undefined ? {} : { digest: row.digest.slice() }),
		subject: row.subject.slice(),
		issuedAtMs: row.issuedAtMs,
		freshnessPinMs: row.freshnessPinMs,
		trustedKeyIds: row.trustedKeyIds.map((key) => key.slice()),
		...(row.undo === undefined
			? {}
			: {
					undo: {
						replaces: row.undo.replaces.slice(),
						reason: row.undo.reason,
						atMs: row.undo.atMs,
					},
				}),
	};
}

function copySuite(row: SuiteRow): SuiteRow {
	return {
		stackId: row.stackId,
		suiteId: row.suiteId,
		testedAtMs: row.testedAtMs,
		certId: row.certId.slice(),
		subject: row.subject.slice(),
	};
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}
