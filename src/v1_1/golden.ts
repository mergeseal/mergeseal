/**
 * Deterministic v1.1 golden vectors. The committed JSON file must match
 * buildGoldenVectors(), and the test suite verifies those vectors.
 */

import { toHex } from "./bytes.js";
import { cArray, cBytes, cInt, cMap, cText, encodeCbor } from "./cbor.js";
import {
	decodeToken,
	delegateCertificate,
	encodeChainToken,
	issueAgentCertificate,
} from "./cert.js";
import { keyPairFromSeed } from "./ed25519.js";
import { encodeFixed } from "./fixed.js";
import { encodeProof, proveBoundary, revocationRoot } from "./merkle.js";
import { commitDigest, createActionProof } from "./pop.js";
import { signRevocationSnapshot } from "./revocation.js";
import type { CertView, HeldOutSuite } from "./types.js";

export type GoldenVectors = {
	readonly surface: "v1.1";
	readonly cbor: readonly { readonly name: string; readonly hex: string }[];
	readonly ed25519: readonly {
		readonly name: string;
		readonly hex: string;
		readonly reason: string;
	}[];
	readonly certificate: {
		readonly token: string;
		readonly cborHex: string;
		readonly certId: string;
		readonly agentId: string;
		readonly scoreBps: number;
	};
	readonly merkle: {
		readonly root: string;
		readonly leafCount: number;
		readonly members: readonly string[];
		readonly absentTarget: string;
		readonly presentTarget: string;
		readonly absentProofHex: string;
	};
	readonly swarm: {
		readonly token: string;
		readonly hops: number;
		readonly tier: number;
		readonly capabilities: readonly string[];
		readonly products: readonly string[];
		readonly usdCap: string;
		readonly freshUntilMs: string;
		readonly expiresAtMs: string;
		readonly scoreBps: number;
	};
	readonly pop: {
		readonly envelope: string;
		readonly digest: string;
		readonly intentHex: string;
		readonly salt: string;
		readonly certId: string;
	};
	readonly revocation: {
		readonly root: string;
		readonly epochMs: string;
		readonly token: string;
	};
};

function seed(byte: number): Uint8Array {
	const out = new Uint8Array(32);
	out[0] = byte;
	return out;
}

export function buildGoldenVectors(): GoldenVectors {
	const issuer = keyPairFromSeed(seed(1));
	const agents = [2, 3, 4, 5, 6].map((byte) => keyPairFromSeed(seed(byte)));
	const rootKey = agents[0];
	if (rootKey === undefined) {
		throw new Error("missing golden agent");
	}
	const behavior = {
		invoke: (input: string) => (input === "a" ? "yes" : "no"),
	};
	const full: HeldOutSuite = {
		id: "held",
		cases: [
			{ id: "one", input: "a", expected: "yes" },
			{ id: "two", input: "b", expected: "no" },
		],
	};
	const partial: HeldOutSuite = {
		id: "partial",
		cases: [
			{ id: "a", input: "a", expected: "yes" },
			{ id: "b", input: "b", expected: "yes" },
			{ id: "c", input: "c", expected: "yes" },
			{ id: "d", input: "d", expected: "yes" },
			{ id: "e", input: "e", expected: "yes" },
			{ id: "f", input: "f", expected: "yes" },
		],
	};
	const issued = issueAgentCertificate({
		issuerId: "issuer",
		issuerKeyId: "ed-1",
		issuerPrivateKey: issuer.privateKey,
		agentPublicKey: rootKey.publicKeyBytes,
		tier: 9,
		capabilities: ["alpha", "beta", "gamma"],
		products: ["perp", "spot"],
		usdCap: 5_000_000n,
		notionalCap: 1n << 63n,
		issuedAtMs: 1_000n,
		freshUntilMs: 5_000n,
		expiresAtMs: 9_000n,
		configBytes: new Uint8Array([1]),
		ownerSecret: new Uint8Array(32).fill(9),
		claims: [],
		behavior,
		suite: full,
	});
	const hops = [
		{
			tier: 7,
			caps: ["alpha", "gamma"],
			usd: 4_000_000n,
			fresh: 4_800n,
			exp: 8_000n,
		},
		{ tier: 6, caps: ["alpha"], usd: 2_000_000n, fresh: 4_500n, exp: 7_000n },
		{ tier: 4, caps: ["alpha"], usd: 500_000n, fresh: 4_200n, exp: 6_000n },
		{ tier: 2, caps: ["alpha"], usd: 100_000n, fresh: 4_000n, exp: 5_500n },
	];
	const chain: CertView[] = [issued.view];
	let parent: CertView = issued.view;
	let parentKey = rootKey.privateKey;
	for (let index = 0; index < hops.length; index += 1) {
		const hop = hops[index];
		const agent = agents[index + 1];
		if (hop === undefined || agent === undefined) {
			throw new Error("missing golden hop");
		}
		const delegated = delegateCertificate({
			parent,
			parentPrivateKey: parentKey,
			agentPublicKey: agent.publicKeyBytes,
			tier: hop.tier,
			capabilities: hop.caps,
			products: ["spot"],
			usdCap: hop.usd,
			notionalCap: hop.usd,
			freshUntilMs: hop.fresh,
			expiresAtMs: hop.exp,
			configBytes: new Uint8Array([index + 2]),
			ownerSecret: new Uint8Array(32).fill(index + 3),
			claims: [],
			behavior,
			suite: index === hops.length - 1 ? partial : full,
		});
		chain.push(delegated.view);
		parent = delegated.view;
		parentKey = agent.privateKey;
	}
	const leaf = chain[chain.length - 1];
	if (leaf === undefined) {
		throw new Error("missing golden leaf");
	}
	const revokedIds = [issued.view.certId, leaf.certId];
	const snapshot = signRevocationSnapshot({
		issuerId: "issuer",
		issuerKeyId: "ed-1",
		issuerPrivateKey: issuer.privateKey,
		epochMs: 40n,
		revokedIds,
	});
	const absentTarget = new Uint8Array(32).fill(0xab);
	const absentProof = proveBoundary(revokedIds, absentTarget);
	const intent = cMap([
		[0, cText("buy")],
		[1, cInt(1n)],
		[2, cBytes(new Uint8Array([9, 8, 7]))],
	]);
	const salt = new Uint8Array(32).fill(4);
	const proof = createActionProof({
		privateKey: parentKey,
		chainId: 1n,
		venueId: "venue",
		certId: leaf.certId,
		nonce: 7n,
		actionKind: "trade",
		validUntilBlock: 100n,
		intent,
		salt,
	});
	const identity = `01${"00".repeat(31)}`;
	const order8 =
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05";
	const order2 = `ec${"ff".repeat(30)}7f`;
	const unreduced = `ed${"ff".repeat(30)}7f`;
	const signBit = `01${"00".repeat(30)}80`;
	const scalarL =
		"edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010";
	return {
		surface: "v1.1",
		cbor: [
			{ name: "uint-1", hex: toHex(encodeCbor(cInt(1))) },
			{ name: "uint-24", hex: toHex(encodeCbor(cInt(24))) },
			{ name: "nint-1", hex: toHex(encodeCbor(cInt(-1n))) },
			{ name: "map-0-to-1", hex: toHex(encodeCbor(cMap([[0, cInt(1)]]))) },
			{
				name: "map-boundary-keys",
				hex: toHex(
					encodeCbor(
						cMap([
							[24, cInt(24)],
							[0, cInt(1)],
							[1, cText("a")],
						]),
					),
				),
			},
			{
				name: "i64-max",
				hex: toHex(encodeCbor(cInt(2n ** 63n - 1n))),
			},
			{
				name: "i128-limb",
				hex: toHex(encodeCbor(encodeFixed(1n << 63n))),
			},
			{ name: "empty-array", hex: toHex(encodeCbor(cArray([]))) },
		],
		ed25519: [
			{ name: "identity", hex: identity, reason: "small_order" },
			{ name: "order-8", hex: order8, reason: "small_order" },
			{ name: "order-2", hex: order2, reason: "small_order" },
			{ name: "unreduced-y", hex: unreduced, reason: "non_canonical" },
			{ name: "identity-sign-bit", hex: signBit, reason: "non_canonical" },
			{
				name: "scalar-L",
				hex: `${"11".repeat(32)}${scalarL}`,
				reason: "non_canonical",
			},
		],
		certificate: {
			token: issued.token,
			cborHex: toHex(requiredToken(issued.token)),
			certId: toHex(issued.view.certId),
			agentId: toHex(issued.view.agentId),
			scoreBps: issued.view.behaviorScoreBps,
		},
		merkle: {
			root: toHex(revocationRoot(revokedIds)),
			leafCount: 2,
			members: revokedIds.map((id) => toHex(id)),
			absentTarget: toHex(absentTarget),
			presentTarget: toHex(issued.view.certId),
			absentProofHex: toHex(encodeCbor(encodeProof(absentProof))),
		},
		swarm: {
			token: encodeChainToken(chain),
			hops: chain.length - 1,
			tier: 2,
			capabilities: ["alpha"],
			products: ["spot"],
			usdCap: "100000",
			freshUntilMs: "4000",
			expiresAtMs: "5500",
			scoreBps: leaf.behaviorScoreBps,
		},
		pop: {
			envelope: proof.envelope,
			digest: toHex(commitDigest(intent, salt)),
			intentHex: toHex(encodeCbor(intent)),
			salt: toHex(salt),
			certId: toHex(leaf.certId),
		},
		revocation: {
			root: toHex(snapshot.root),
			epochMs: snapshot.epochMs.toString(),
			token: encodeChainToken(chain, {
				snapshot,
				proofs: chain.map((cert) => proveBoundary(revokedIds, cert.certId)),
			}),
		},
	};
}

function requiredToken(token: string): Uint8Array {
	const bytes = decodeToken(token);
	if (bytes === undefined) {
		throw new Error("golden token did not decode");
	}
	return bytes;
}
