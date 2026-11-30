/**
 * SHA-256 Merkle trees for salted claims and revocation non-inclusion.
 * Odd levels promote the last node instead of duplicating it.
 * Audit steps are bound to the leaf index and the leaf count.
 */

import { bytesEqual, compareBytes } from "./bytes.js";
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
	encodeCbor,
	readMap,
} from "./cbor.js";
import { isToken, SALT_BYTES, sha256 } from "./domain.js";
import { I64_MAX, I64_MIN } from "./fixed.js";
import type {
	ClaimInput,
	ClaimProof,
	ClaimValue,
	MerkleStep,
	NonInclusionProof,
	ProofNode,
} from "./types.js";
import { CertificateError } from "./types.js";

const EMPTY = Uint8Array.of(0x02);

export function emptyRoot(): Uint8Array {
	return sha256([EMPTY]);
}

export function revocationLeaf(certId: Uint8Array): Uint8Array {
	return sha256([Uint8Array.of(0x00), certId]);
}

export function sortedUniqueIds(ids: readonly Uint8Array[]): Uint8Array[] {
	const sorted = [...ids].sort(compareBytes);
	for (let index = 1; index < sorted.length; index += 1) {
		const current = sorted[index];
		const previous = sorted[index - 1];
		if (
			current !== undefined &&
			previous !== undefined &&
			bytesEqual(current, previous)
		) {
			throw new CertificateError("invalid_input", "duplicate revocation id");
		}
	}
	return sorted;
}

export function revocationRoot(ids: readonly Uint8Array[]): Uint8Array {
	return fold(sortedUniqueIds(ids).map((id) => revocationLeaf(id)));
}

export function claimLeaf(claim: ClaimInput): Uint8Array {
	assertClaim(claim);
	return sha256([Uint8Array.of(0x00), encodeCbor(claimMap(claim))]);
}

export function claimsRoot(claims: readonly ClaimInput[]): Uint8Array {
	return fold(sortClaims(claims).map((claim) => claimLeaf(claim)));
}

export function proveClaim(
	claims: readonly ClaimInput[],
	predicate: string,
): ClaimProof {
	const sorted = sortClaims(claims);
	const index = sorted.findIndex((claim) => claim.predicate === predicate);
	const claim = sorted[index];
	if (claim === undefined || index < 0) {
		throw new CertificateError("invalid_input", "claim predicate is absent");
	}
	const leaves = sorted.map((item) => claimLeaf(item));
	return { leafCount: leaves.length, index, steps: audit(leaves, index) };
}

export function verifyClaimProof(
	root: Uint8Array,
	leafCount: number,
	claim: ClaimInput,
	proof: ClaimProof,
): boolean {
	try {
		assertClaim(claim);
	} catch {
		return false;
	}
	if (proof.leafCount !== leafCount) {
		return false;
	}
	return verifyIndexed(
		claimLeaf(claim),
		proof.index,
		leafCount,
		proof.steps,
		root,
	);
}

export function proveBoundary(
	ids: readonly Uint8Array[],
	target: Uint8Array,
): NonInclusionProof {
	const sorted = sortedUniqueIds(ids);
	const leaves = sorted.map((id) => revocationLeaf(id));
	let low = 0;
	let high = sorted.length;
	while (low < high) {
		const mid = (low + high) >> 1;
		const current = sorted[mid];
		if (current === undefined) {
			break;
		}
		if (compareBytes(current, target) < 0) {
			low = mid + 1;
		} else {
			high = mid;
		}
	}
	return {
		leafCount: sorted.length,
		...(low > 0 ? { pred: nodeAt(sorted, leaves, low - 1) } : {}),
		...(low < sorted.length ? { succ: nodeAt(sorted, leaves, low) } : {}),
	};
}

export function evaluateMembership(
	root: Uint8Array,
	proof: NonInclusionProof,
	target: Uint8Array,
): "absent" | "present" | "invalid" {
	if (!Number.isInteger(proof.leafCount) || proof.leafCount < 0) {
		return "invalid";
	}
	if (proof.leafCount === 0) {
		if (proof.pred !== undefined || proof.succ !== undefined) {
			return "invalid";
		}
		return bytesEqual(root, emptyRoot()) ? "absent" : "invalid";
	}
	if (
		proof.pred !== undefined &&
		!validNode(root, proof.leafCount, proof.pred)
	) {
		return "invalid";
	}
	if (
		proof.succ !== undefined &&
		!validNode(root, proof.leafCount, proof.succ)
	) {
		return "invalid";
	}
	if (
		(proof.pred !== undefined && bytesEqual(proof.pred.certId, target)) ||
		(proof.succ !== undefined && bytesEqual(proof.succ.certId, target))
	) {
		return "present";
	}
	if (proof.pred === undefined && proof.succ === undefined) {
		return "invalid";
	}
	if (proof.pred === undefined && proof.succ !== undefined) {
		if (proof.succ.index !== 0) {
			return "invalid";
		}
		return compareBytes(target, proof.succ.certId) < 0 ? "absent" : "invalid";
	}
	if (proof.pred !== undefined && proof.succ === undefined) {
		if (proof.pred.index !== proof.leafCount - 1) {
			return "invalid";
		}
		return compareBytes(proof.pred.certId, target) < 0 ? "absent" : "invalid";
	}
	if (proof.pred === undefined || proof.succ === undefined) {
		return "invalid";
	}
	if (proof.succ.index !== proof.pred.index + 1) {
		return "invalid";
	}
	if (
		compareBytes(proof.pred.certId, target) < 0 &&
		compareBytes(target, proof.succ.certId) < 0
	) {
		return "absent";
	}
	return "invalid";
}

export function encodeProof(proof: NonInclusionProof): Cbor {
	const entries: Array<readonly [number, Cbor]> = [[0, cInt(proof.leafCount)]];
	if (proof.pred !== undefined) {
		entries.push([1, encodeNode(proof.pred)]);
	}
	if (proof.succ !== undefined) {
		entries.push([2, encodeNode(proof.succ)]);
	}
	return cMap(entries);
}

export function decodeProof(value: Cbor): NonInclusionProof | undefined {
	const map = readMap(value, [0, 1, 2], [0]);
	if (map === undefined) {
		return undefined;
	}
	const leafCount = asSafeCount(asUint(map.get(0)));
	if (leafCount === undefined) {
		return undefined;
	}
	const pred = map.has(1) ? decodeNode(map.get(1)) : undefined;
	const succ = map.has(2) ? decodeNode(map.get(2)) : undefined;
	if (
		(map.has(1) && pred === undefined) ||
		(map.has(2) && succ === undefined)
	) {
		return undefined;
	}
	return {
		leafCount,
		...(pred !== undefined ? { pred } : {}),
		...(succ !== undefined ? { succ } : {}),
	};
}

export function encodeClaimProof(proof: ClaimProof): Cbor {
	return cMap([
		[0, cInt(proof.leafCount)],
		[1, cInt(proof.index)],
		[2, cArray(proof.steps.map((step) => encodeStep(step)))],
	]);
}

export function decodeClaimProof(value: Cbor): ClaimProof | undefined {
	const map = readMap(value, [0, 1, 2], [0, 1, 2]);
	if (map === undefined) {
		return undefined;
	}
	const leafCount = asSafeCount(asUint(map.get(0)));
	const index = asSafeCount(asUint(map.get(1)));
	const steps = decodeSteps(map.get(2));
	if (leafCount === undefined || index === undefined || steps === undefined) {
		return undefined;
	}
	return { leafCount, index, steps };
}

function nodeAt(
	ids: readonly Uint8Array[],
	leaves: readonly Uint8Array[],
	index: number,
): ProofNode {
	const certId = ids[index];
	if (certId === undefined) {
		throw new CertificateError("invalid_input", "revocation index missing");
	}
	return { index, certId, steps: audit(leaves, index) };
}

function validNode(
	root: Uint8Array,
	leafCount: number,
	node: ProofNode,
): boolean {
	if (node.certId.length !== 32) {
		return false;
	}
	return verifyIndexed(
		revocationLeaf(node.certId),
		node.index,
		leafCount,
		node.steps,
		root,
	);
}

function verifyIndexed(
	leaf: Uint8Array,
	index: number,
	leafCount: number,
	steps: readonly MerkleStep[],
	root: Uint8Array,
): boolean {
	if (
		!Number.isInteger(index) ||
		!Number.isInteger(leafCount) ||
		index < 0 ||
		leafCount <= 0 ||
		index >= leafCount
	) {
		return false;
	}
	let hash = leaf;
	let cursor = index;
	let count = leafCount;
	let stepIndex = 0;
	while (count > 1) {
		const step = steps[stepIndex];
		if (step === undefined) {
			return false;
		}
		stepIndex += 1;
		const carry = count % 2 === 1 && cursor === count - 1;
		if (carry) {
			if (step.kind !== "carry") {
				return false;
			}
		} else if (step.kind !== "sibling") {
			return false;
		} else {
			const side: 0 | 1 = cursor % 2 === 0 ? 1 : 0;
			if (step.side !== side || step.hash.length !== 32) {
				return false;
			}
			hash =
				step.side === 0 ? parent(step.hash, hash) : parent(hash, step.hash);
		}
		cursor = Math.floor(cursor / 2);
		count = Math.ceil(count / 2);
	}
	return stepIndex === steps.length && bytesEqual(hash, root);
}

function audit(leaves: readonly Uint8Array[], index: number): MerkleStep[] {
	if (index < 0 || index >= leaves.length) {
		throw new CertificateError("invalid_input", "merkle index out of range");
	}
	const steps: MerkleStep[] = [];
	let level = leaves.slice();
	let cursor = index;
	while (level.length > 1) {
		const carry = level.length % 2 === 1 && cursor === level.length - 1;
		if (carry) {
			steps.push({ kind: "carry" });
		} else {
			const sibling = level[cursor ^ 1];
			if (sibling === undefined) {
				throw new CertificateError("invalid_input", "merkle sibling missing");
			}
			steps.push({
				kind: "sibling",
				side: cursor % 2 === 0 ? 1 : 0,
				hash: sibling,
			});
		}
		level = foldLevel(level);
		cursor = Math.floor(cursor / 2);
	}
	return steps;
}

function fold(leaves: readonly Uint8Array[]): Uint8Array {
	if (leaves.length === 0) {
		return emptyRoot();
	}
	let level = leaves.slice();
	while (level.length > 1) {
		level = foldLevel(level);
	}
	return level[0] ?? emptyRoot();
}

function foldLevel(level: readonly Uint8Array[]): Uint8Array[] {
	const next: Uint8Array[] = [];
	for (let index = 0; index < level.length; index += 2) {
		const left = level[index];
		const right = level[index + 1];
		if (left === undefined) {
			break;
		}
		next.push(right === undefined ? left : parent(left, right));
	}
	return next;
}

function parent(left: Uint8Array, right: Uint8Array): Uint8Array {
	return sha256([Uint8Array.of(0x01), left, right]);
}

function sortClaims(claims: readonly ClaimInput[]): ClaimInput[] {
	for (const claim of claims) {
		assertClaim(claim);
	}
	const sorted = [...claims].sort((left, right) => {
		if (left.predicate < right.predicate) {
			return -1;
		}
		if (left.predicate > right.predicate) {
			return 1;
		}
		return 0;
	});
	for (let index = 1; index < sorted.length; index += 1) {
		if (sorted[index]?.predicate === sorted[index - 1]?.predicate) {
			throw new CertificateError("invalid_input", "duplicate claim predicate");
		}
	}
	return sorted;
}

function assertClaim(claim: ClaimInput): void {
	if (!isToken(claim.predicate)) {
		throw new CertificateError(
			"invalid_input",
			"claim predicate is not a token",
		);
	}
	if (claim.salt.length !== SALT_BYTES) {
		throw new CertificateError("invalid_input", "claim salt must be 32 bytes");
	}
	encodeClaimValue(claim.value);
}

function claimMap(claim: ClaimInput): Cbor {
	return cMap([
		[0, cBytes(claim.salt)],
		[1, cText(claim.predicate)],
		[2, encodeClaimValue(claim.value)],
	]);
}

function encodeClaimValue(value: ClaimValue): Cbor {
	if (typeof value === "bigint") {
		if (value < I64_MIN || value > I64_MAX) {
			throw new CertificateError(
				"invalid_input",
				"claim integer must fit in i64",
			);
		}
		return cInt(value);
	}
	if (typeof value === "string") {
		return cText(value);
	}
	if (value instanceof Uint8Array) {
		return cBytes(value);
	}
	throw new CertificateError(
		"invalid_input",
		"claim value type is unsupported",
	);
}

function encodeNode(node: ProofNode): Cbor {
	return cMap([
		[0, cInt(node.index)],
		[1, cBytes(node.certId)],
		[2, cArray(node.steps.map((step) => encodeStep(step)))],
	]);
}

function encodeStep(step: MerkleStep): Cbor {
	if (step.kind === "carry") {
		return cMap([[0, cInt(1)]]);
	}
	return cMap([
		[0, cInt(0)],
		[1, cInt(step.side)],
		[2, cBytes(step.hash)],
	]);
}

function decodeNode(value: Cbor | undefined): ProofNode | undefined {
	if (value === undefined) {
		return undefined;
	}
	const map = readMap(value, [0, 1, 2], [0, 1, 2]);
	if (map === undefined) {
		return undefined;
	}
	const index = asSafeCount(asUint(map.get(0)));
	const certId = asBytes(map.get(1), 32);
	const steps = decodeSteps(map.get(2));
	if (index === undefined || certId === undefined || steps === undefined) {
		return undefined;
	}
	return { index, certId, steps };
}

function decodeSteps(value: Cbor | undefined): MerkleStep[] | undefined {
	const items = asArray(value);
	if (items === undefined || items.length > 64) {
		return undefined;
	}
	const steps: MerkleStep[] = [];
	for (const item of items) {
		const step = decodeStep(item);
		if (step === undefined) {
			return undefined;
		}
		steps.push(step);
	}
	return steps;
}

function decodeStep(value: Cbor): MerkleStep | undefined {
	const map = readMap(value, [0, 1, 2], [0]);
	if (map === undefined) {
		return undefined;
	}
	const kind = asUint(map.get(0));
	if (kind === 1n) {
		if (map.has(1) || map.has(2)) {
			return undefined;
		}
		return { kind: "carry" };
	}
	if (kind !== 0n) {
		return undefined;
	}
	const side = asUint(map.get(1));
	const hash = asBytes(map.get(2), 32);
	if ((side !== 0n && side !== 1n) || hash === undefined) {
		return undefined;
	}
	return { kind: "sibling", side: side === 0n ? 0 : 1, hash };
}

function asSafeCount(value: bigint | undefined): number | undefined {
	if (value === undefined || value > BigInt(Number.MAX_SAFE_INTEGER)) {
		return undefined;
	}
	return Number(value);
}

export function decodeClaimValue(value: Cbor): ClaimValue | undefined {
	if (value.type === "int") {
		if (value.value < I64_MIN || value.value > I64_MAX) {
			return undefined;
		}
		return value.value;
	}
	if (value.type === "text") {
		return value.value;
	}
	if (value.type === "bytes") {
		return value.value;
	}
	return undefined;
}

export function claimValueEquals(left: ClaimValue, right: ClaimValue): boolean {
	if (typeof left === "bigint" || typeof right === "bigint") {
		return left === right;
	}
	if (typeof left === "string" || typeof right === "string") {
		return left === right;
	}
	return bytesEqual(left, right);
}
