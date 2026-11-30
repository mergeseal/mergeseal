/**
 * Signed, monotonic revocation-root snapshots and stapled proofs.
 */

import { concat } from "./bytes.js";
import {
	asBytes,
	asText,
	asUint,
	type Cbor,
	cArray,
	cBytes,
	cInt,
	cMap,
	cText,
	encodeCbor,
	readMap,
} from "./cbor.js";
import {
	assertToken,
	asUint64,
	DST_REVOCATION_ROOT,
	WIRE_VERSION,
} from "./domain.js";
import { signMessage } from "./ed25519.js";
import {
	decodeProof,
	emptyRoot,
	encodeProof,
	revocationRoot,
	sortedUniqueIds,
} from "./merkle.js";
import type { NonInclusionProof, RevocationSnapshot, Staple } from "./types.js";
import { CertificateError } from "./types.js";

export function signRevocationSnapshot(options: {
	readonly issuerId: string;
	readonly issuerKeyId: string;
	readonly issuerPrivateKey: string;
	readonly epochMs: bigint | number;
	readonly revokedIds: readonly Uint8Array[];
}): RevocationSnapshot {
	assertToken(options.issuerId, "issuerId");
	assertToken(options.issuerKeyId, "issuerKeyId");
	for (const id of options.revokedIds) {
		if (id.length !== 32) {
			throw new CertificateError(
				"invalid_input",
				"revoked cert id must be 32 bytes",
			);
		}
	}
	const sorted = sortedUniqueIds(options.revokedIds);
	const snapshot: RevocationSnapshot = {
		issuerId: options.issuerId,
		issuerKeyId: options.issuerKeyId,
		epochMs: asUint64(options.epochMs, "epochMs"),
		leafCount: sorted.length,
		root: sorted.length === 0 ? emptyRoot() : revocationRoot(sorted),
		signature: new Uint8Array(),
	};
	const signature = signMessage(
		options.issuerPrivateKey,
		concat([DST_REVOCATION_ROOT, snapshotBody(snapshot)]),
	);
	return { ...snapshot, signature };
}

export function snapshotBody(snapshot: RevocationSnapshot): Uint8Array {
	return encodeCbor(snapshotMap(snapshot));
}

export function encodeStaple(staple: Staple): Cbor {
	return cMap([
		[0, snapshotMap(staple.snapshot)],
		[1, cBytes(staple.snapshot.signature)],
		[2, cArray(staple.proofs.map((proof) => encodeProof(proof)))],
	]);
}

export function decodeStaple(value: Cbor | undefined): Staple | undefined {
	if (value === undefined) {
		return undefined;
	}
	const map = readMap(value, [0, 1, 2], [0, 1, 2]);
	if (map === undefined) {
		return undefined;
	}
	const snapshot = decodeSnapshot(map.get(0), asBytes(map.get(1), 64));
	const proofsValue = map.get(2);
	if (snapshot === undefined || proofsValue === undefined) {
		return undefined;
	}
	if (proofsValue.type !== "array") {
		return undefined;
	}
	const proofs: NonInclusionProof[] = [];
	for (const item of proofsValue.value) {
		const proof = decodeProof(item);
		if (proof === undefined) {
			return undefined;
		}
		proofs.push(proof);
	}
	return { snapshot, proofs };
}

function snapshotMap(snapshot: RevocationSnapshot): Cbor {
	return cMap([
		[0, cInt(WIRE_VERSION)],
		[1, cText(snapshot.issuerId)],
		[2, cText(snapshot.issuerKeyId)],
		[3, cInt(snapshot.epochMs)],
		[4, cInt(snapshot.leafCount)],
		[5, cBytes(snapshot.root)],
	]);
}

function decodeSnapshot(
	value: Cbor | undefined,
	signature: Uint8Array | undefined,
): RevocationSnapshot | undefined {
	if (value === undefined || signature === undefined) {
		return undefined;
	}
	const map = readMap(value, [0, 1, 2, 3, 4, 5], [0, 1, 2, 3, 4, 5]);
	if (map === undefined || asUint(map.get(0)) !== BigInt(WIRE_VERSION)) {
		return undefined;
	}
	const issuerId = asText(map.get(1));
	const issuerKeyId = asText(map.get(2));
	const epochMs = asUint(map.get(3));
	const leafCountValue = asUint(map.get(4));
	const root = asBytes(map.get(5), 32);
	if (
		issuerId === undefined ||
		issuerKeyId === undefined ||
		epochMs === undefined ||
		leafCountValue === undefined ||
		root === undefined ||
		!isTokenText(issuerId) ||
		!isTokenText(issuerKeyId) ||
		leafCountValue > BigInt(Number.MAX_SAFE_INTEGER)
	) {
		return undefined;
	}
	return {
		issuerId,
		issuerKeyId,
		epochMs,
		leafCount: Number(leafCountValue),
		root,
		signature,
	};
}

function isTokenText(value: string): boolean {
	return /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/.test(value);
}
