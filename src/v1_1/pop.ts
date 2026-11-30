/**
 * Agent-Proof: an Ed25519 signature over a commit-reveal action binding.
 * Trade and cancel use separate nonce lanes. Closeouts share the cancel lane.
 */

import { base64UrlDecodeStrict, base64UrlEncode } from "./b64.js";
import { bytesEqual, concat, toHex } from "./bytes.js";
import {
	asBytes,
	asText,
	asUint,
	type Cbor,
	cBytes,
	cInt,
	cMap,
	cText,
	decodeCanonical,
	encodeCbor,
	readMap,
} from "./cbor.js";
import {
	assertToken,
	asUint64,
	DST_ACTION,
	SALT_BYTES,
	sha256,
	WIRE_VERSION,
} from "./domain.js";
import { signMessage, verifyMessage } from "./ed25519.js";
import type { ActionKind, NonceLane } from "./types.js";
import { assertNever, CertificateError } from "./types.js";

export type NonceStore = {
	has(certId: Uint8Array, lane: NonceLane, nonce: bigint): boolean;
	add(certId: Uint8Array, lane: NonceLane, nonce: bigint): void;
};

export type ActionProof = {
	readonly envelope: string;
	readonly payloadDigest: Uint8Array;
	readonly nonceLane: NonceLane;
	readonly actionKind: ActionKind;
};

export function createNonceStore(): NonceStore {
	const seen = new Set<string>();
	const key = (certId: Uint8Array, lane: NonceLane, nonce: bigint): string =>
		`${toHex(certId)}:${lane}:${nonce.toString()}`;
	return {
		has(certId, lane, nonce) {
			return seen.has(key(certId, lane, nonce));
		},
		add(certId, lane, nonce) {
			seen.add(key(certId, lane, nonce));
		},
	};
}

export function actionLane(kind: ActionKind): NonceLane {
	switch (kind) {
		case "trade":
			return 0;
		case "cancel":
		case "closeout":
			return 1;
		default:
			return assertNever(kind);
	}
}

export function actionCode(kind: ActionKind): number {
	switch (kind) {
		case "trade":
			return 0;
		case "cancel":
			return 1;
		case "closeout":
			return 2;
		default:
			return assertNever(kind);
	}
}

export function commitDigest(intent: Cbor, salt: Uint8Array): Uint8Array {
	if (salt.length !== SALT_BYTES) {
		throw new CertificateError("invalid_input", "salt must be 32 bytes");
	}
	return sha256([encodeCbor(intent), salt]);
}

export function createActionProof(options: {
	readonly privateKey: string;
	readonly chainId: bigint | number;
	readonly venueId: string;
	readonly certId: Uint8Array;
	readonly nonce: bigint | number;
	readonly actionKind: ActionKind;
	readonly nonceLane?: NonceLane;
	readonly validUntilBlock: bigint | number;
	readonly intent: Cbor;
	readonly salt: Uint8Array;
}): ActionProof {
	assertToken(options.venueId, "venueId");
	if (options.certId.length !== 32) {
		throw new CertificateError("invalid_input", "certId must be 32 bytes");
	}
	const nonceLane = options.nonceLane ?? actionLane(options.actionKind);
	const payloadDigest = commitDigest(options.intent, options.salt);
	const body = cMap([
		[0, cInt(WIRE_VERSION)],
		[1, cInt(asUint64(options.chainId, "chainId"))],
		[2, cText(options.venueId)],
		[3, cBytes(options.certId)],
		[4, cInt(asUint64(options.nonce, "nonce"))],
		[5, cInt(nonceLane)],
		[6, cInt(asUint64(options.validUntilBlock, "validUntilBlock"))],
		[7, cInt(actionCode(options.actionKind))],
		[8, cBytes(payloadDigest)],
	]);
	const bodyBytes = encodeCbor(body);
	const signature = signMessage(
		options.privateKey,
		concat([DST_ACTION, bodyBytes]),
	);
	const envelope = encodeCbor(
		cMap([
			[0, body],
			[1, cBytes(signature)],
			[2, options.intent],
			[3, cBytes(options.salt)],
		]),
	);
	return {
		envelope: base64UrlEncode(envelope),
		payloadDigest,
		nonceLane,
		actionKind: options.actionKind,
	};
}

export type ProofFailure =
	| "malformed"
	| "bad_signature"
	| "bad_proof"
	| "wrong_lane"
	| "replay"
	| "proof_expired";

export type ProofSuccess = {
	readonly ok: true;
	readonly actionKind: ActionKind;
	readonly nonceLane: NonceLane;
	readonly nonce: bigint;
	readonly chainId: bigint;
	readonly venueId: string;
	readonly certId: Uint8Array;
	readonly validUntilBlock: bigint;
	readonly payloadDigest: Uint8Array;
};

export type ProofVerification =
	| ProofSuccess
	| { readonly ok: false; readonly reason: ProofFailure };

export function verifyActionProof(
	proof: string,
	options: {
		readonly publicKey: Uint8Array;
		readonly certId: Uint8Array;
		readonly blockHeight?: bigint | number;
		readonly expectedChainId?: bigint | number;
		readonly expectedVenueId?: string;
		readonly nonceStore?: NonceStore;
		readonly commitNonce?: boolean;
	},
): ProofVerification {
	const raw = base64UrlDecodeStrict(proof);
	if (raw === undefined) {
		return { ok: false, reason: "malformed" };
	}
	let decoded: Cbor;
	try {
		decoded = decodeCanonical(raw);
	} catch {
		return { ok: false, reason: "malformed" };
	}
	const map = readMap(decoded, [0, 1, 2, 3], [0, 1, 2, 3]);
	if (map === undefined) {
		return { ok: false, reason: "malformed" };
	}
	const body = map.get(0);
	const signature = asBytes(map.get(1), 64);
	const intent = map.get(2);
	const salt = asBytes(map.get(3), SALT_BYTES);
	if (
		body === undefined ||
		signature === undefined ||
		intent === undefined ||
		salt === undefined
	) {
		return { ok: false, reason: "malformed" };
	}
	const fields = readProofBody(body);
	if (fields === undefined) {
		return { ok: false, reason: "malformed" };
	}
	let bodyBytes: Uint8Array;
	let digest: Uint8Array;
	try {
		bodyBytes = encodeCbor(body);
		digest = commitDigest(intent, salt);
	} catch {
		return { ok: false, reason: "malformed" };
	}
	if (!bytesEqual(digest, fields.payloadDigest)) {
		return { ok: false, reason: "bad_proof" };
	}
	if (!bytesEqual(fields.certId, options.certId)) {
		return { ok: false, reason: "bad_proof" };
	}
	if (
		options.expectedChainId !== undefined &&
		asUint64(options.expectedChainId, "expectedChainId") !== fields.chainId
	) {
		return { ok: false, reason: "bad_proof" };
	}
	if (
		options.expectedVenueId !== undefined &&
		options.expectedVenueId !== fields.venueId
	) {
		return { ok: false, reason: "bad_proof" };
	}
	if (
		!verifyMessage(
			options.publicKey,
			concat([DST_ACTION, bodyBytes]),
			signature,
		)
	) {
		return { ok: false, reason: "bad_signature" };
	}
	if (fields.nonceLane !== actionLane(fields.actionKind)) {
		return { ok: false, reason: "wrong_lane" };
	}
	if (options.blockHeight !== undefined) {
		const height = asUint64(options.blockHeight, "blockHeight");
		if (height > fields.validUntilBlock) {
			return { ok: false, reason: "proof_expired" };
		}
	}
	if (options.nonceStore?.has(fields.certId, fields.nonceLane, fields.nonce)) {
		return { ok: false, reason: "replay" };
	}
	if (options.commitNonce !== false) {
		options.nonceStore?.add(fields.certId, fields.nonceLane, fields.nonce);
	}
	return { ok: true, ...fields };
}

type ProofFields = {
	readonly actionKind: ActionKind;
	readonly nonceLane: NonceLane;
	readonly nonce: bigint;
	readonly chainId: bigint;
	readonly venueId: string;
	readonly certId: Uint8Array;
	readonly validUntilBlock: bigint;
	readonly payloadDigest: Uint8Array;
};

function readProofBody(body: Cbor): ProofFields | undefined {
	const map = readMap(
		body,
		[0, 1, 2, 3, 4, 5, 6, 7, 8],
		[0, 1, 2, 3, 4, 5, 6, 7, 8],
	);
	if (map === undefined || asUint(map.get(0)) !== BigInt(WIRE_VERSION)) {
		return undefined;
	}
	const chainId = asUint(map.get(1));
	const venueId = asText(map.get(2));
	const certId = asBytes(map.get(3), 32);
	const nonce = asUint(map.get(4));
	const lane = asUint(map.get(5));
	const validUntilBlock = asUint(map.get(6));
	const code = asUint(map.get(7));
	const payloadDigest = asBytes(map.get(8), 32);
	if (
		chainId === undefined ||
		venueId === undefined ||
		!isVenue(venueId) ||
		certId === undefined ||
		nonce === undefined ||
		(lane !== 0n && lane !== 1n) ||
		validUntilBlock === undefined ||
		payloadDigest === undefined
	) {
		return undefined;
	}
	const actionKind = kindFromCode(code);
	if (actionKind === undefined) {
		return undefined;
	}
	return {
		actionKind,
		nonceLane: lane === 0n ? 0 : 1,
		nonce,
		chainId,
		venueId,
		certId,
		validUntilBlock,
		payloadDigest,
	};
}

function kindFromCode(code: bigint | undefined): ActionKind | undefined {
	if (code === 0n) {
		return "trade";
	}
	if (code === 1n) {
		return "cancel";
	}
	if (code === 2n) {
		return "closeout";
	}
	return undefined;
}

function isVenue(value: string): boolean {
	return /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/.test(value);
}
