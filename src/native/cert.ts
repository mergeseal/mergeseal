/**
 * Native certificate: core, optional seals, salted claim commitments, undo.
 * Wire is ac1. plus canonical CBOR. v1.1 tokens fail this parser.
 */

import { base64UrlDecodeStrict, base64UrlEncode } from "../v1_1/b64.js";
import { bytesEqual, concat, toHex } from "../v1_1/bytes.js";
import {
	asArray,
	asBytes,
	asUint,
	type Cbor,
	cArray,
	cBytes,
	cInt,
	cMap,
	cText,
	decodeCanonical,
	encodeCbor,
	readMap,
} from "../v1_1/cbor.js";
import { sha256 } from "../v1_1/domain.js";
import {
	keyPairFromSeed,
	signMessage,
	verifyMessage,
} from "../v1_1/ed25519.js";
import {
	ALG_ED25519,
	CERT_ID_BYTES,
	COMMITMENT_BYTES,
	CORE_PLUS_SEAL_BUDGET,
	DST_CERT_ID,
	DST_ED25519,
	KID_BYTES,
	MAX_CERT_BYTES,
	MAX_DERIVED_TIER,
	NATIVE_VERSION,
	NativeError,
	SALT_BYTES,
	SEAL_BYTES,
	SUBJECT_BYTES,
	type UndoReason,
} from "./domain.js";

export type NativeCore = {
	readonly issuedAtMs: bigint;
	readonly freshUntilMs: bigint;
	readonly expiresAtMs: bigint;
	readonly tier: number;
	readonly capsBits: bigint;
	/** False when key 4 was omitted on the wire and tier is the default. */
	readonly tierOnWire?: boolean;
};

export type NativeSeal = {
	readonly alg: 1;
	readonly kid: Uint8Array;
	readonly covers: readonly number[];
	readonly sig: Uint8Array;
};

export type NativeUndo = {
	readonly replaces: Uint8Array;
	readonly reason: UndoReason;
	readonly atMs: bigint;
};

export type NativeCert = {
	readonly version: number;
	readonly subject: Uint8Array;
	readonly core: NativeCore;
	readonly seals: readonly NativeSeal[];
	readonly claims: ReadonlyMap<number, Uint8Array>;
	readonly undo?: NativeUndo;
};

export type Open = {
	readonly claimId: number;
	readonly salt: Uint8Array;
	readonly value: Cbor;
};

export type SealInput = {
	readonly privateKey: string;
	readonly kid: Uint8Array;
	readonly covers: readonly number[];
};

export type IssueInput = {
	readonly subject: Uint8Array;
	readonly issuedAtMs: bigint;
	readonly freshUntilMs: bigint;
	readonly expiresAtMs: bigint;
	readonly tier?: number;
	readonly capsBits?: bigint;
	readonly claims?: ReadonlyMap<number, Uint8Array>;
	readonly undo?: NativeUndo;
	readonly seals?: readonly SealInput[];
};

export type IssuedNative = {
	readonly cert: NativeCert;
	readonly bytes: Uint8Array;
	readonly token: string;
	readonly id: Uint8Array;
};

const U64 = 2n ** 64n;
const COVER_KEYS = new Set([1, 2, 3, 5, 6]);

export function certificateDigest(bytes: Uint8Array): Uint8Array {
	return sha256([DST_CERT_ID, bytes]);
}

export function certificateId(bytes: Uint8Array): Uint8Array {
	return certificateDigest(bytes).slice(0, CERT_ID_BYTES);
}

/**
 * Salted flat commitment for native map key 5.
 *
 * @deprecated Native flat commitments are deprecated and reserved.
 * They are removed at v1.0. New claims use the v1.1 Merkle `claims_root`
 * with a 32-byte salt. This function stays so an old opening still parses.
 */
export function claimCommitment(salt: Uint8Array, value: Cbor): Uint8Array {
	if (salt.length !== SALT_BYTES) {
		throw new NativeError("invalid", "salt must be 16 bytes");
	}
	return sha256([salt, encodeCbor(value)]);
}

export function textValue(text: string): Cbor {
	return cText(text);
}

export function uintValue(value: bigint): Cbor {
	if (value < 0n || value >= U64) {
		throw new NativeError("invalid", "claim uint is out of range");
	}
	return cInt(value);
}

export function issueNative(input: IssueInput): IssuedNative {
	const base = unsignedCert(input);
	const seals = (input.seals ?? []).map((seal) =>
		signSeal(base, seal.privateKey, seal.kid, seal.covers),
	);
	const bytes = encodeCert({ ...base, seals });
	const cert = decodeCert(bytes);
	if (cert === undefined) {
		throw new NativeError("malformed", "issued certificate did not round-trip");
	}
	return { cert, bytes, token: tokenOf(bytes), id: certificateId(bytes) };
}

export function encodeCert(cert: NativeCert): Uint8Array {
	const problem = structureProblem(cert);
	if (problem !== undefined) {
		throw new NativeError("invalid", problem);
	}
	const entries: (readonly [number, Cbor])[] = [
		[1, cInt(cert.version)],
		[2, cBytes(cert.subject)],
		[3, coreCbor(cert.core)],
	];
	if (cert.seals.length > 0) {
		entries.push([4, cArray(cert.seals.map(sealCbor))]);
	}
	if (cert.claims.size > 0) {
		entries.push([5, claimsCbor(cert.claims)]);
	}
	if (cert.undo !== undefined) {
		entries.push([6, undoCbor(cert.undo)]);
	}
	const bytes = encodeCbor(cMap(entries));
	if (bytes.length > MAX_CERT_BYTES) {
		throw new NativeError("invalid", "certificate exceeds 4096 bytes");
	}
	return bytes;
}

export function decodeCert(bytes: Uint8Array): NativeCert | undefined {
	if (bytes.length === 0 || bytes.length > MAX_CERT_BYTES) {
		return undefined;
	}
	let decoded: Cbor;
	try {
		decoded = decodeCanonical(bytes);
	} catch {
		return undefined;
	}
	const map = readMap(decoded, [1, 2, 3, 4, 5, 6], [1, 2, 3]);
	if (map === undefined || asUint(map.get(1)) !== BigInt(NATIVE_VERSION)) {
		return undefined;
	}
	const subject = asBytes(map.get(2), SUBJECT_BYTES);
	const core = decodeCore(map.get(3));
	if (subject === undefined || core === undefined) {
		return undefined;
	}
	const seals = decodeSeals(map.get(4));
	const claims = decodeClaims(map.get(5));
	const undo = decodeUndo(map.get(6));
	if (seals === undefined || claims === undefined || undo === undefined) {
		return undefined;
	}
	const cert: NativeCert = {
		version: NATIVE_VERSION,
		subject: subject.slice(),
		core,
		seals,
		claims,
		...(undo.present ? { undo: undo.value } : {}),
	};
	if (structureProblem(cert) !== undefined) {
		return undefined;
	}
	return cert;
}

export function tokenOf(bytes: Uint8Array): string {
	return `ac1.${base64UrlEncode(bytes)}`;
}

export function parseNativeToken(token: string): IssuedNative | undefined {
	if (!token.startsWith("ac1.")) {
		return undefined;
	}
	const bytes = base64UrlDecodeStrict(token.slice(4));
	if (bytes === undefined) {
		return undefined;
	}
	const cert = decodeCert(bytes);
	if (cert === undefined) {
		return undefined;
	}
	return { cert, bytes, token, id: certificateId(bytes) };
}

export function signSeal(
	cert: NativeCert,
	privateKey: string,
	kid: Uint8Array,
	covers: readonly number[],
): NativeSeal {
	if (kid.length !== KID_BYTES) {
		throw new NativeError("invalid", "seal kid must be 32 bytes");
	}
	const normalized = normalizeCovers(covers);
	if (normalized === undefined || !coversExist(cert, normalized)) {
		throw new NativeError("invalid", "seal covers a missing key");
	}
	return {
		alg: ALG_ED25519,
		kid: kid.slice(),
		covers: normalized,
		sig: signMessage(privateKey, signingMessage(cert, normalized)),
	};
}

export function verifySeal(
	cert: NativeCert,
	seal: NativeSeal,
	publicKey: Uint8Array,
): boolean {
	if (
		seal.alg !== ALG_ED25519 ||
		publicKey.length !== KID_BYTES ||
		seal.sig.length !== SEAL_BYTES
	) {
		return false;
	}
	const covers = normalizeCovers(seal.covers);
	if (covers === undefined || !coversExist(cert, covers)) {
		return false;
	}
	return verifyMessage(publicKey, signingMessage(cert, covers), seal.sig);
}

export function sealsVerify(
	cert: NativeCert,
	keys: ReadonlyMap<string, Uint8Array>,
): boolean {
	if (cert.seals.length === 0) {
		return false;
	}
	for (const seal of cert.seals) {
		const key = keys.get(toHex(seal.kid));
		if (key === undefined || !verifySeal(cert, seal, key)) {
			return false;
		}
	}
	return true;
}

export function sealCoversTrust(cert: NativeCert): boolean {
	return cert.seals.some(
		(seal) => seal.covers.includes(2) && seal.covers.includes(3),
	);
}

export function encodeOpen(open: Open): Uint8Array {
	if (
		!Number.isSafeInteger(open.claimId) ||
		open.claimId < 0 ||
		open.salt.length !== SALT_BYTES
	) {
		throw new NativeError("invalid", "open claim is malformed");
	}
	return encodeCbor(
		cMap([
			[1, cInt(open.claimId)],
			[2, cBytes(open.salt)],
			[3, open.value],
		]),
	);
}

/**
 * `aco.` token for one deprecated flat-commitment opening.
 *
 * @deprecated Native flat commitments are deprecated and reserved.
 * They are removed at v1.0. New claims use the v1.1 Merkle `claims_root`
 * with a 32-byte salt.
 */
export function openToken(open: Open): string {
	return `aco.${base64UrlEncode(encodeOpen(open))}`;
}

/**
 * Parses one deprecated `aco.` opening.
 *
 * @deprecated Native flat commitments are deprecated and reserved.
 * They are removed at v1.0. New claims use the v1.1 Merkle `claims_root`
 * with a 32-byte salt. This function stays so an old opening still parses.
 */
export function parseOpenToken(token: string): Open | undefined {
	if (!token.startsWith("aco.")) {
		return undefined;
	}
	const bytes = base64UrlDecodeStrict(token.slice(4));
	if (bytes === undefined) {
		return undefined;
	}
	try {
		const map = readMap(decodeCanonical(bytes), [1, 2, 3], [1, 2, 3]);
		if (map === undefined) {
			return undefined;
		}
		const claimId = asUint(map.get(1));
		const salt = asBytes(map.get(2), SALT_BYTES);
		const value = map.get(3);
		if (
			claimId === undefined ||
			claimId > BigInt(Number.MAX_SAFE_INTEGER) ||
			salt === undefined ||
			value === undefined
		) {
			return undefined;
		}
		return { claimId: Number(claimId), salt: salt.slice(), value };
	} catch {
		return undefined;
	}
}

/**
 * Compares one deprecated `aco.` opening to map key 5.
 *
 * @deprecated Native flat commitments are deprecated and reserved.
 * They are removed at v1.0. New claims use the v1.1 Merkle `claims_root`
 * with a 32-byte salt. This function stays so an old opening still parses.
 */
export function checkDisclosure(
	cert: NativeCert,
	open: Open,
): { readonly ok: true } | { readonly ok: false } {
	const expected = cert.claims.get(open.claimId);
	if (expected === undefined || open.salt.length !== SALT_BYTES) {
		return { ok: false };
	}
	try {
		return { ok: bytesEqual(expected, claimCommitment(open.salt, open.value)) };
	} catch {
		return { ok: false };
	}
}

export function acceptReversal(
	priorBytes: Uint8Array,
	nextBytes: Uint8Array,
	keys: ReadonlyMap<string, Uint8Array>,
):
	| { readonly ok: true; readonly atMs: bigint; readonly reason: UndoReason }
	| { readonly ok: false; readonly reason: string } {
	const prior = decodeCert(priorBytes);
	const next = decodeCert(nextBytes);
	if (prior === undefined || next === undefined || next.undo === undefined) {
		return { ok: false, reason: "malformed" };
	}
	if (!bytesEqual(next.undo.replaces, certificateId(priorBytes))) {
		return { ok: false, reason: "replaces" };
	}
	if (next.undo.atMs < prior.core.issuedAtMs) {
		return { ok: false, reason: "stale_undo" };
	}
	if (prior.seals.length > 0) {
		if (!sealsVerify(next, keys)) {
			return { ok: false, reason: "bad_signature" };
		}
		if (!next.seals.some((seal) => seal.covers.includes(6))) {
			return { ok: false, reason: "undo_unsealed" };
		}
	}
	return { ok: true, atMs: next.undo.atMs, reason: next.undo.reason };
}

export function referenceCorePlusSeal(): IssuedNative & {
	readonly publicKey: Uint8Array;
} {
	const seed = new Uint8Array(32);
	seed[0] = 7;
	const keys = keyPairFromSeed(seed);
	const subject = new Uint8Array(SUBJECT_BYTES);
	subject.fill(0x11);
	const issued = issueNative({
		subject,
		issuedAtMs: 1_700_000_000_000n,
		freshUntilMs: 4_102_444_800_000n,
		expiresAtMs: 4_102_444_800_001n,
		tier: 1,
		capsBits: 1n,
		seals: [
			{
				privateKey: keys.privateKey,
				kid: keys.publicKeyBytes,
				covers: [2, 3],
			},
		],
	});
	if (issued.bytes.length > CORE_PLUS_SEAL_BUDGET) {
		throw new NativeError(
			"budget",
			`canonical core plus one seal is ${issued.bytes.length} bytes`,
		);
	}
	return { ...issued, publicKey: keys.publicKeyBytes };
}

export function kidHex(bytes: Uint8Array): string {
	return toHex(bytes);
}

function unsignedCert(input: IssueInput): NativeCert {
	const cert: NativeCert = {
		version: NATIVE_VERSION,
		subject: input.subject.slice(),
		core: {
			issuedAtMs: input.issuedAtMs,
			freshUntilMs: input.freshUntilMs,
			expiresAtMs: input.expiresAtMs,
			tier: input.tier ?? 0,
			capsBits: input.capsBits ?? 0n,
		},
		seals: [],
		claims: input.claims ?? new Map<number, Uint8Array>(),
		...(input.undo === undefined ? {} : { undo: cloneUndo(input.undo) }),
	};
	const problem = structureProblem(cert);
	if (problem !== undefined) {
		throw new NativeError("invalid", problem);
	}
	return cert;
}

function structureProblem(cert: NativeCert): string | undefined {
	if (cert.version !== NATIVE_VERSION) {
		return "version must be 2";
	}
	if (cert.subject.length !== SUBJECT_BYTES) {
		return "subject must be 32 bytes";
	}
	const coreProblem = coreProblemOf(cert.core);
	if (coreProblem !== undefined) {
		return coreProblem;
	}
	for (const [id, commitment] of cert.claims) {
		if (
			!Number.isSafeInteger(id) ||
			id < 0 ||
			commitment.length !== COMMITMENT_BYTES
		) {
			return "claim commitment must be 32 bytes";
		}
	}
	if (cert.undo !== undefined) {
		const problem = undoProblem(cert.undo);
		if (problem !== undefined) {
			return problem;
		}
	}
	for (const seal of cert.seals) {
		const problem = sealProblem(seal);
		if (problem !== undefined) {
			return problem;
		}
		if (!coversExist(cert, seal.covers)) {
			return "seal covers a missing key";
		}
	}
	return undefined;
}

function coreProblemOf(core: NativeCore): string | undefined {
	if (
		!inU64(core.issuedAtMs) ||
		!inU64(core.freshUntilMs) ||
		!inU64(core.expiresAtMs)
	) {
		return "timestamps must fit in u64";
	}
	if (
		core.issuedAtMs > core.freshUntilMs ||
		core.freshUntilMs > core.expiresAtMs ||
		core.issuedAtMs >= core.expiresAtMs
	) {
		return "issued_at_ms <= fresh_until_ms <= expires_at_ms and issued_at_ms < expires_at_ms";
	}
	if (
		!Number.isInteger(core.tier) ||
		core.tier < 0 ||
		core.tier > MAX_DERIVED_TIER
	) {
		return "tier must be 0..7";
	}
	if (!inU64(core.capsBits)) {
		return "caps bitset must fit in u64";
	}
	return undefined;
}

function undoProblem(undo: NativeUndo): string | undefined {
	if (undo.replaces.length !== CERT_ID_BYTES) {
		return "undo replaces must be 16 bytes";
	}
	if (!isUndoReason(undo.reason)) {
		return "undo reason must be 1, 2, or 3";
	}
	if (!inU64(undo.atMs)) {
		return "undo at_ms must fit in u64";
	}
	return undefined;
}

function sealProblem(seal: NativeSeal): string | undefined {
	if (seal.alg !== ALG_ED25519) {
		return "seal alg must be 1";
	}
	if (seal.kid.length !== KID_BYTES || seal.sig.length !== SEAL_BYTES) {
		return "seal kid and signature have a fixed length";
	}
	if (normalizeCovers(seal.covers) === undefined) {
		return "seal covers are not a set of uints";
	}
	return undefined;
}

function coversExist(cert: NativeCert, covers: readonly number[]): boolean {
	const normalized = normalizeCovers(covers);
	if (normalized === undefined) {
		return false;
	}
	for (const key of normalized) {
		if (!COVER_KEYS.has(key)) {
			return false;
		}
		if (key === 5 && cert.claims.size === 0) {
			return false;
		}
		if (key === 6 && cert.undo === undefined) {
			return false;
		}
	}
	return true;
}

function normalizeCovers(covers: readonly number[]): number[] | undefined {
	if (covers.length === 0) {
		return undefined;
	}
	const sorted = [...covers].sort((left, right) => left - right);
	const unique: number[] = [];
	for (const key of sorted) {
		if (!Number.isInteger(key) || key < 0) {
			return undefined;
		}
		if (unique[unique.length - 1] === key) {
			return undefined;
		}
		unique.push(key);
	}
	return unique;
}

function signingMessage(
	cert: NativeCert,
	covers: readonly number[],
): Uint8Array {
	const normalized = normalizeCovers(covers);
	if (normalized === undefined || !coversExist(cert, normalized)) {
		throw new NativeError("invalid", "seal covers a missing key");
	}
	return concat([
		DST_ED25519,
		encodeCbor(cMap(normalized.map((key) => [key, coveredField(cert, key)]))),
	]);
}

function coveredField(cert: NativeCert, key: number): Cbor {
	switch (key) {
		case 1:
			return cInt(cert.version);
		case 2:
			return cBytes(cert.subject);
		case 3:
			return coreCbor(cert.core);
		case 5:
			return claimsCbor(cert.claims);
		case 6:
			if (cert.undo === undefined) {
				throw new NativeError("invalid", "seal covers missing undo");
			}
			return undoCbor(cert.undo);
		default:
			throw new NativeError("invalid", `seal cannot cover key ${key}`);
	}
}

function coreCbor(core: NativeCore): Cbor {
	const entries: (readonly [number, Cbor])[] = [
		[1, cInt(core.issuedAtMs)],
		[2, cInt(core.freshUntilMs)],
		[3, cInt(core.expiresAtMs)],
	];
	if (core.tierOnWire !== false) {
		entries.push([4, cInt(core.tier)]);
	}
	entries.push([5, cInt(core.capsBits)]);
	return cMap(entries);
}

function claimsCbor(claims: ReadonlyMap<number, Uint8Array>): Cbor {
	const entries: (readonly [number, Cbor])[] = [];
	for (const [id, commitment] of claims) {
		entries.push([id, cBytes(commitment)]);
	}
	return cMap(entries);
}

function undoCbor(undo: NativeUndo): Cbor {
	return cMap([
		[1, cBytes(undo.replaces)],
		[2, cInt(undo.reason)],
		[3, cInt(undo.atMs)],
	]);
}

function sealCbor(seal: NativeSeal): Cbor {
	const covers = normalizeCovers(seal.covers);
	if (covers === undefined) {
		throw new NativeError("invalid", "seal covers are not a set of uints");
	}
	return cMap([
		[1, cInt(seal.alg)],
		[2, cBytes(seal.kid)],
		[3, cArray(covers.map((key) => cInt(key)))],
		[4, cBytes(seal.sig)],
	]);
}

function decodeCore(value: Cbor | undefined): NativeCore | undefined {
	if (value === undefined) {
		return undefined;
	}
	const map = readMap(value, [1, 2, 3, 4, 5], [1, 2, 3, 5]);
	if (map === undefined) {
		return undefined;
	}
	const issuedAtMs = asUint(map.get(1));
	const freshUntilMs = asUint(map.get(2));
	const expiresAtMs = asUint(map.get(3));
	const tierRaw = map.has(4) ? asUint(map.get(4)) : 0n;
	const capsBits = asUint(map.get(5));
	if (
		issuedAtMs === undefined ||
		freshUntilMs === undefined ||
		expiresAtMs === undefined ||
		tierRaw === undefined ||
		capsBits === undefined ||
		tierRaw > BigInt(MAX_DERIVED_TIER)
	) {
		return undefined;
	}
	return {
		issuedAtMs,
		freshUntilMs,
		expiresAtMs,
		tier: Number(tierRaw),
		capsBits,
		tierOnWire: map.has(4),
	};
}

function decodeSeals(
	value: Cbor | undefined,
): readonly NativeSeal[] | undefined {
	if (value === undefined) {
		return [];
	}
	const items = asArray(value);
	if (items === undefined || items.length === 0) {
		return undefined;
	}
	const seals: NativeSeal[] = [];
	for (const item of items) {
		const map = readMap(item, [1, 2, 3, 4], [1, 2, 3, 4]);
		if (map === undefined || asUint(map.get(1)) !== BigInt(ALG_ED25519)) {
			return undefined;
		}
		const kid = asBytes(map.get(2), KID_BYTES);
		const sig = asBytes(map.get(4), SEAL_BYTES);
		const covers = decodeCovers(map.get(3));
		if (kid === undefined || sig === undefined || covers === undefined) {
			return undefined;
		}
		seals.push({
			alg: ALG_ED25519,
			kid: kid.slice(),
			covers,
			sig: sig.slice(),
		});
	}
	return seals;
}

function decodeCovers(value: Cbor | undefined): number[] | undefined {
	const items = asArray(value);
	if (items === undefined || items.length === 0) {
		return undefined;
	}
	const covers: number[] = [];
	for (const item of items) {
		const key = asUint(item);
		if (key === undefined || key > BigInt(Number.MAX_SAFE_INTEGER)) {
			return undefined;
		}
		covers.push(Number(key));
	}
	return covers;
}

function decodeClaims(
	value: Cbor | undefined,
): ReadonlyMap<number, Uint8Array> | undefined {
	if (value === undefined) {
		return new Map();
	}
	if (value.type !== "map" || value.value.length === 0) {
		return undefined;
	}
	const claims = new Map<number, Uint8Array>();
	for (const [key, item] of value.value) {
		if (key > BigInt(Number.MAX_SAFE_INTEGER)) {
			return undefined;
		}
		const commitment = asBytes(item, COMMITMENT_BYTES);
		if (commitment === undefined) {
			return undefined;
		}
		claims.set(Number(key), commitment.slice());
	}
	return claims;
}

function decodeUndo(
	value: Cbor | undefined,
): { present: false } | { present: true; value: NativeUndo } | undefined {
	if (value === undefined) {
		return { present: false };
	}
	const map = readMap(value, [1, 2, 3], [1, 2, 3]);
	if (map === undefined) {
		return undefined;
	}
	const replaces = asBytes(map.get(1), CERT_ID_BYTES);
	const reason = reasonOf(asUint(map.get(2)));
	const atMs = asUint(map.get(3));
	if (replaces === undefined || reason === undefined || atMs === undefined) {
		return undefined;
	}
	return {
		present: true,
		value: { replaces: replaces.slice(), reason, atMs },
	};
}

function cloneUndo(undo: NativeUndo): NativeUndo {
	return {
		replaces: undo.replaces.slice(),
		reason: undo.reason,
		atMs: undo.atMs,
	};
}

function reasonOf(value: bigint | undefined): UndoReason | undefined {
	switch (value) {
		case 1n:
			return 1;
		case 2n:
			return 2;
		case 3n:
			return 3;
		default:
			return undefined;
	}
}

function isUndoReason(value: number): value is UndoReason {
	return reasonOf(BigInt(value)) !== undefined;
}

function inU64(value: bigint): boolean {
	return value >= 0n && value < U64;
}
