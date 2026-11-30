/**
 * Verify a v1.1 token. Structural failure is rejected.
 * A structurally valid chain then resolves to fresh, stale, expired, or revoked.
 */

import { bytesEqual, concat } from "./bytes.js";
import { attenuated, deriveSwarmId, parseToken } from "./cert.js";
import {
	agentId,
	asInteger,
	DST_CERT,
	DST_DELEGATION,
	DST_REVOCATION_ROOT,
	sha256,
} from "./domain.js";
import { inspectPublicKey, verifyMessage } from "./ed25519.js";
import { evaluateMembership, verifyClaimProof } from "./merkle.js";
import { snapshotBody } from "./revocation.js";
import type {
	CertView,
	ClaimCheck,
	IssuerKeyset,
	Meet,
	RejectReason,
	Staple,
	VerifyResult,
} from "./types.js";
import { CertificateError } from "./types.js";

export type VerifyOptions = {
	readonly issuers: readonly IssuerKeyset[];
	readonly nowMs?: bigint | number;
	readonly notBeforeIssuedAtMs?: bigint | number;
	readonly notBeforeRevocationEpochMs?: bigint | number;
	readonly pinnedRevocationRoot?: Uint8Array;
	readonly requireRevocation?: boolean;
	readonly claims?: readonly ClaimCheck[];
	readonly configBytes?: Uint8Array;
	readonly ownerSecret?: Uint8Array;
};

export function verifyCertificate(
	token: string,
	options: VerifyOptions,
): VerifyResult {
	const nowMs = resolveNow(options.nowMs);
	const issuedPin = optionalUint(
		options.notBeforeIssuedAtMs,
		"notBeforeIssuedAtMs",
	);
	const epochPin = optionalUint(
		options.notBeforeRevocationEpochMs,
		"notBeforeRevocationEpochMs",
	);
	const parsed = parseToken(token);
	if (parsed === undefined) {
		return reject("malformed");
	}
	const chain = checkChain(parsed.certs, options.issuers);
	if (!chain.ok) {
		return reject(chain.reason);
	}
	const predicate = checkPredicates(chain.meet, chain.leaf, options);
	if (predicate !== undefined) {
		return {
			ok: false,
			state: "rejected",
			reason: predicate,
			meet: chain.meet,
		};
	}
	const revocation = checkRevocation(
		parsed.staple,
		chain.rootIssuerId,
		parsed.certs,
		options,
	);
	if (revocation.kind === "reject") {
		return reject(revocation.reason);
	}
	if (revocation.kind === "revoked") {
		return { ok: false, state: "revoked", reason: "revoked", meet: chain.meet };
	}
	if (nowMs >= chain.meet.expiresAtMs) {
		return { ok: false, state: "expired", reason: "expired", meet: chain.meet };
	}
	if (nowMs >= chain.meet.freshUntilMs) {
		return { ok: false, state: "stale", reason: "stale", meet: chain.meet };
	}
	if (issuedPin !== undefined && chain.meet.issuedAtMs < issuedPin) {
		return {
			ok: false,
			state: "rejected",
			reason: "timestamp_downgrade",
			meet: chain.meet,
		};
	}
	if (
		revocation.kind === "checked" &&
		epochDowngrade(
			revocation.epochMs,
			revocation.root,
			epochPin,
			options.pinnedRevocationRoot,
		)
	) {
		return {
			ok: false,
			state: "rejected",
			reason: "timestamp_downgrade",
			meet: chain.meet,
		};
	}
	return { ok: true, state: "fresh", meet: chain.meet };
}

type ChainOk = {
	readonly ok: true;
	readonly meet: Meet;
	readonly leaf: CertView;
	readonly rootIssuerId: string;
};

type ChainFail = { readonly ok: false; readonly reason: RejectReason };

function checkChain(
	certs: readonly CertView[],
	issuers: readonly IssuerKeyset[],
): ChainOk | ChainFail {
	const root = certs[0];
	if (root === undefined || root.kind !== "agent") {
		return { ok: false, reason: "malformed" };
	}
	for (let index = 1; index < certs.length; index += 1) {
		if (certs[index]?.kind !== "delegation") {
			return { ok: false, reason: "malformed" };
		}
	}
	const issuerKey = findIssuerKey(issuers, root.issuerId, root.issuerKeyId);
	if (issuerKey === undefined) {
		return { ok: false, reason: "untrusted_issuer" };
	}
	if (inspectPublicKey(issuerKey) !== undefined) {
		return { ok: false, reason: "bad_signature" };
	}
	if (
		!verifyMessage(issuerKey, concat([DST_CERT, root.body]), root.signature)
	) {
		return { ok: false, reason: "bad_signature" };
	}
	const seenCerts: Uint8Array[] = [];
	const seenAgents: Uint8Array[] = [];
	for (const cert of certs) {
		if (seenCerts.some((id) => bytesEqual(id, cert.certId))) {
			return { ok: false, reason: "duplicate" };
		}
		if (seenAgents.some((id) => bytesEqual(id, cert.agentId))) {
			return { ok: false, reason: "cycle" };
		}
		seenCerts.push(cert.certId);
		seenAgents.push(cert.agentId);
	}
	for (let index = 1; index < certs.length; index += 1) {
		const parent = certs[index - 1];
		const child = certs[index];
		if (
			parent === undefined ||
			child === undefined ||
			child.kind !== "delegation"
		) {
			return { ok: false, reason: "malformed" };
		}
		if (
			!verifyMessage(
				parent.agentPublicKey,
				concat([DST_DELEGATION, child.body]),
				child.signature,
			)
		) {
			return { ok: false, reason: "bad_signature" };
		}
		if (!bytesEqual(child.parentCertId, parent.certId)) {
			return { ok: false, reason: "malformed" };
		}
		if (!attenuated(parent, child)) {
			return { ok: false, reason: "attenuation" };
		}
	}
	for (const cert of certs) {
		if (inspectPublicKey(cert.agentPublicKey) !== undefined) {
			return { ok: false, reason: "bad_signature" };
		}
		if (!bytesEqual(agentId(cert.agentPublicKey), cert.agentId)) {
			return { ok: false, reason: "malformed" };
		}
	}
	const leaf = certs[certs.length - 1];
	if (leaf === undefined) {
		return { ok: false, reason: "malformed" };
	}
	return {
		ok: true,
		meet: meetOf(certs, root),
		leaf,
		rootIssuerId: root.issuerId,
	};
}

function narrowTokens(
	current: readonly string[],
	next: readonly string[],
): readonly string[] {
	const narrowed: string[] = [];
	let index = 0;
	for (const item of current) {
		while (index < next.length) {
			const candidate = next[index];
			if (candidate === undefined || candidate >= item) {
				break;
			}
			index += 1;
		}
		if (next[index] === item) {
			narrowed.push(item);
			index += 1;
		}
	}
	return narrowed;
}

function meetOf(
	certs: readonly CertView[],
	root: CertView & { kind: "agent" },
): Meet {
	let tier = root.tier;
	let capabilities = root.capabilities;
	let products = root.products;
	let usdCap = root.usdCap;
	let notionalCap = root.notionalCap;
	let freshUntilMs = root.freshUntilMs;
	let expiresAtMs = root.expiresAtMs;
	let behaviorScoreBps = root.behaviorScoreBps;
	const agentIds: Uint8Array[] = [];
	const certIds: Uint8Array[] = [];
	for (const cert of certs) {
		tier = Math.min(tier, cert.tier);
		capabilities = narrowTokens(capabilities, cert.capabilities);
		products = narrowTokens(products, cert.products);
		if (cert.usdCap < usdCap) {
			usdCap = cert.usdCap;
		}
		if (cert.notionalCap < notionalCap) {
			notionalCap = cert.notionalCap;
		}
		if (cert.freshUntilMs < freshUntilMs) {
			freshUntilMs = cert.freshUntilMs;
		}
		if (cert.expiresAtMs < expiresAtMs) {
			expiresAtMs = cert.expiresAtMs;
		}
		if (cert.behaviorScoreBps < behaviorScoreBps) {
			behaviorScoreBps = cert.behaviorScoreBps;
		}
		agentIds.push(cert.agentId);
		certIds.push(cert.certId);
	}
	const leaf = certs[certs.length - 1] ?? root;
	return {
		swarmId: deriveSwarmId(agentIds),
		agentId: leaf.agentId,
		agentPublicKey: leaf.agentPublicKey,
		certId: leaf.certId,
		certIds,
		tier,
		capabilities,
		products,
		usdCap,
		notionalCap,
		freshUntilMs,
		expiresAtMs,
		issuedAtMs: root.issuedAtMs,
		behaviorScoreBps,
		hops: certs.length - 1,
	};
}

function checkPredicates(
	meet: Meet,
	leaf: CertView,
	options: VerifyOptions,
): RejectReason | undefined {
	if (options.claims !== undefined) {
		for (const claim of options.claims) {
			const ok = verifyClaimProof(
				leaf.claimsRoot,
				claim.proof.leafCount,
				claim,
				claim.proof,
			);
			if (!ok) {
				return "predicate_failed";
			}
		}
	}
	if (
		options.configBytes !== undefined &&
		!bytesEqual(sha256([options.configBytes]), leaf.configDriftHash)
	) {
		return "predicate_failed";
	}
	if (
		options.ownerSecret !== undefined &&
		!bytesEqual(sha256([meet.agentId, options.ownerSecret]), leaf.ownerBinding)
	) {
		return "predicate_failed";
	}
	return undefined;
}

type RevocationCheck =
	| { readonly kind: "skip" }
	| { readonly kind: "revoked" }
	| {
			readonly kind: "checked";
			readonly epochMs: bigint;
			readonly root: Uint8Array;
	  }
	| { readonly kind: "reject"; readonly reason: RejectReason };

function checkRevocation(
	staple: Staple | undefined,
	issuerId: string,
	certs: readonly CertView[],
	options: VerifyOptions,
): RevocationCheck {
	if (staple === undefined) {
		return options.requireRevocation === true
			? { kind: "reject", reason: "revocation_missing" }
			: { kind: "skip" };
	}
	if (staple.snapshot.issuerId !== issuerId) {
		return { kind: "reject", reason: "malformed" };
	}
	if (staple.proofs.length !== certs.length) {
		return { kind: "reject", reason: "malformed" };
	}
	const key = findIssuerKey(
		options.issuers,
		staple.snapshot.issuerId,
		staple.snapshot.issuerKeyId,
	);
	if (key === undefined || inspectPublicKey(key) !== undefined) {
		return {
			kind: "reject",
			reason: key === undefined ? "untrusted_issuer" : "bad_signature",
		};
	}
	const signed = verifyMessage(
		key,
		concat([DST_REVOCATION_ROOT, snapshotBody(staple.snapshot)]),
		staple.snapshot.signature,
	);
	if (!signed) {
		return { kind: "reject", reason: "bad_signature" };
	}
	for (let index = 0; index < certs.length; index += 1) {
		const cert = certs[index];
		const proof = staple.proofs[index];
		if (cert === undefined || proof === undefined) {
			return { kind: "reject", reason: "malformed" };
		}
		if (proof.leafCount !== staple.snapshot.leafCount) {
			return { kind: "reject", reason: "malformed" };
		}
		const membership = evaluateMembership(
			staple.snapshot.root,
			proof,
			cert.certId,
		);
		if (membership === "invalid") {
			return { kind: "reject", reason: "malformed" };
		}
		if (membership === "present") {
			return { kind: "revoked" };
		}
	}
	return {
		kind: "checked",
		epochMs: staple.snapshot.epochMs,
		root: staple.snapshot.root,
	};
}

function epochDowngrade(
	epochMs: bigint,
	root: Uint8Array,
	pin: bigint | undefined,
	pinnedRoot: Uint8Array | undefined,
): boolean {
	if (pin !== undefined && epochMs < pin) {
		return true;
	}
	if (
		pin !== undefined &&
		pinnedRoot !== undefined &&
		epochMs === pin &&
		!bytesEqual(root, pinnedRoot)
	) {
		return true;
	}
	return false;
}

function findIssuerKey(
	issuers: readonly IssuerKeyset[],
	issuerId: string,
	kid: string,
): Uint8Array | undefined {
	for (const issuer of issuers) {
		if (issuer.issuerId !== issuerId) {
			continue;
		}
		for (const key of issuer.keys) {
			if (key.kid === kid) {
				return key.publicKey;
			}
		}
	}
	return undefined;
}

function reject(reason: RejectReason): VerifyResult {
	return { ok: false, state: "rejected", reason };
}

function resolveNow(value: bigint | number | undefined): bigint {
	if (value === undefined) {
		return BigInt(Date.now());
	}
	const parsed = optionalUint(value, "nowMs");
	if (parsed === undefined) {
		throw new CertificateError("invalid_input", "nowMs is required");
	}
	return parsed;
}

function optionalUint(
	value: bigint | number | undefined,
	label: string,
): bigint | undefined {
	if (value === undefined) {
		return undefined;
	}
	const parsed = asInteger(value, label);
	if (parsed < 0n || parsed >= 2n ** 64n) {
		throw new CertificateError("invalid_input", `${label} must fit in u64`);
	}
	return parsed;
}
