import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";

import {
	type ActionKind,
	behaviorScoreBps,
	buildGoldenVectors,
	CertificateError,
	type CertView,
	cArray,
	cBytes,
	certBlocksAction,
	cInt,
	cMap,
	createActionProof,
	createHttpMiddleware,
	createMcpMiddleware,
	createNonceStore,
	cText,
	DST_DELEGATION,
	decodeCanonical,
	decodeCbor,
	decodeFixed,
	decodeProof,
	decodeToken,
	delegateCertificate,
	encodeCbor,
	encodeChainToken,
	encodeFixed,
	encodeToken,
	evaluateMembership,
	formatIssuerJwks,
	fromHex,
	inspectPublicKey,
	inspectSignature,
	issueAgentCertificate,
	keyPairFromSeed,
	type McpLikeRequest,
	parseIssuerJwks,
	parseToken,
	proveBoundary,
	proveClaim,
	type RequestState,
	revocationRoot,
	signDomain,
	signedEnvelope,
	signRevocationSnapshot,
	tdiv,
	toHex,
	verifyActionProof,
	verifyAgentRequest,
	verifyCertificate,
	verifyMessage,
	WIRE_VERSION,
} from "mergeseal/v1.1";

const ISSUER_SEED = fromHex(`01${"00".repeat(31)}`);
const issuer = keyPairFromSeed(ISSUER_SEED);
const issuers = [
	{
		issuerId: "issuer",
		keys: [{ kid: "ed-1", publicKey: issuer.publicKeyBytes }],
	},
];

function agent(byte: number) {
	return keyPairFromSeed(
		fromHex(`${byte.toString(16).padStart(2, "0")}${"00".repeat(31)}`),
	);
}

const yes = { invoke: (input: string) => (input === "a" ? "yes" : "no") };
const held = {
	id: "held",
	cases: [
		{ id: "one", input: "a", expected: "yes" },
		{ id: "two", input: "b", expected: "no" },
	],
};

function issueRoot(
	publicKey: Uint8Array,
	overrides: Partial<Parameters<typeof issueAgentCertificate>[0]> = {},
) {
	return issueAgentCertificate({
		issuerId: "issuer",
		issuerKeyId: "ed-1",
		issuerPrivateKey: issuer.privateKey,
		agentPublicKey: publicKey,
		tier: 9,
		capabilities: ["alpha", "beta"],
		products: ["perp", "spot"],
		usdCap: 5_000_000n,
		notionalCap: 5_000_000n,
		issuedAtMs: 1_000n,
		freshUntilMs: 5_000n,
		expiresAtMs: 9_000n,
		configBytes: new Uint8Array([1]),
		ownerSecret: new Uint8Array(16).fill(9),
		claims: [],
		behavior: yes,
		suite: held,
		...overrides,
	});
}

describe("v1.1 canonical CBOR", () => {
	it("encodes the deterministic fixtures used by other implementations", () => {
		assert.equal(toHex(encodeCbor(cInt(1))), "01");
		assert.equal(toHex(encodeCbor(cInt(23))), "17");
		assert.equal(toHex(encodeCbor(cInt(24))), "1818");
		assert.equal(toHex(encodeCbor(cInt(-1n))), "20");
		assert.equal(toHex(encodeCbor(cMap([[0, cInt(1)]]))), "a10001");
		assert.equal(toHex(encodeCbor(cInt(2n ** 63n - 1n))), "1b7fffffffffffffff");
		assert.equal(toHex(encodeCbor(cInt(-(2n ** 63n)))), "3b7fffffffffffffff");
		const boundary = encodeCbor(
			cMap([
				[24, cInt(24)],
				[0, cInt(1)],
				[1, cText("a")],
			]),
		);
		assert.equal(toHex(boundary), "a3000101616118181818");
		assert.deepEqual(decodeCanonical(boundary), decodeCbor(boundary));
	});

	it("rejects non-minimal integers, floats, tags, duplicates, and trailing bytes", () => {
		for (const hex of [
			"1801",
			"190018",
			"f4",
			"f5",
			"f6",
			"f97e00",
			"fa3f800000",
			"fb3ff0000000000000",
			"c101",
			"9f01ff",
			"5fff",
			"a201020103",
		]) {
			assert.throws(
				() => decodeCanonical(fromHex(hex)),
				/CborError|non-minimal|tags|indefinite|increasing|duplicate/,
			);
		}
		assert.throws(() => decodeCbor(fromHex("0102")), /trailing/);
		const token = encodeToken(fromHex("1801"));
		const result = verifyCertificate(token, { issuers, nowMs: 2_000n });
		assert.equal(result.ok, false);
		assert.equal(result.reason, "malformed");
	});

	it("caps nesting at 16 containers", () => {
		let shallow = cInt(1);
		for (let depth = 0; depth < 16; depth += 1) {
			shallow = cArray([shallow]);
		}
		assert.equal(decodeCanonical(encodeCbor(shallow)).type, "array");
		let deep = cInt(1);
		for (let depth = 0; depth < 17; depth += 1) {
			deep = cArray([deep]);
		}
		assert.throws(() => encodeCbor(deep), /depth/);
	});

	it("encodes amounts above i64 as canonical limbs", () => {
		const limb = 1n << 63n;
		assert.equal(
			toHex(encodeCbor(encodeFixed(limb))),
			"82001b8000000000000000",
		);
		assert.equal(decodeFixed(encodeFixed(limb)), limb);
		assert.equal(decodeFixed(encodeFixed(1_500_000n)), 1_500_000n);
		assert.equal(decodeFixed(cArray([cInt(0n), cInt(1n)])), undefined);
		assert.equal(tdiv(-5n, 2n), -2n);
		assert.equal(behaviorScoreBps(1, 6), 1666);
		assert.notEqual(behaviorScoreBps(1, 6), Math.round((1 / 6) * 10_000));
	});
});

describe("v1.1 strict base64url and Ed25519", () => {
	it("rejects padding, whitespace, and non-zero trailing bits", () => {
		const letter = decodeToken("ac1.YQ");
		assert.ok(letter);
		assert.equal(toHex(letter), "61");
		assert.equal(decodeToken("ac1.YR"), undefined);
		assert.equal(decodeToken("ac1.YQ=="), undefined);
		assert.equal(decodeToken("ac1.YQ "), undefined);
		assert.equal(decodeToken("ac1._x"), undefined);
		const one = decodeToken("ac1._w");
		assert.ok(one);
		assert.equal(toHex(one), "ff");
	});

	it("matches RFC 8032 and rejects non-canonical signatures and small-order keys", () => {
		const seed = fromHex(
			"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
		);
		const keys = keyPairFromSeed(seed);
		const signature = fromHex(
			"e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
		);
		assert.equal(
			toHex(keys.publicKeyBytes),
			"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
		);
		assert.equal(
			verifyMessage(keys.publicKeyBytes, new Uint8Array(), signature),
			true,
		);
		const lifted = signature.slice();
		lifted.set(
			fromHex(
				"edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
			),
			32,
		);
		assert.equal(inspectSignature(lifted), "non_canonical");
		assert.equal(
			verifyMessage(keys.publicKeyBytes, new Uint8Array(), lifted),
			false,
		);
		assert.equal(
			inspectPublicKey(fromHex(`01${"00".repeat(31)}`)),
			"small_order",
		);
		assert.equal(
			inspectPublicKey(fromHex(`ed${"ff".repeat(30)}7f`)),
			"non_canonical",
		);
		assert.equal(inspectPublicKey(keys.publicKeyBytes), undefined);
		assert.equal(WIRE_VERSION, 1);
	});
});

describe("v1.1 certificates", () => {
	it("verifies a fresh certificate and rejects tampering", () => {
		const keys = agent(0x22);
		const issued = issueRoot(keys.publicKeyBytes);
		const ok = verifyCertificate(issued.token, { issuers, nowMs: 2_000n });
		assert.equal(ok.ok, true);
		assert.equal(ok.state, "fresh");
		assert.equal(ok.meet?.behaviorScoreBps, 10_000);
		assert.deepEqual(ok.meet?.capabilities, ["alpha", "beta"]);
		const raw = decodeToken(issued.token);
		assert.ok(raw);
		const flipped = raw.slice();
		const last = flipped.length - 1;
		const byte = flipped[last] ?? 0;
		flipped[last] = byte ^ 0x01;
		const tampered = verifyCertificate(encodeToken(flipped), {
			issuers,
			nowMs: 2_000n,
		});
		assert.equal(tampered.ok, false);
		assert.equal(tampered.reason, "bad_signature");
	});

	it("reports stale, expired, and timestamp downgrade", () => {
		const issued = issueRoot(agent(0x23).publicKeyBytes);
		assert.equal(
			verifyCertificate(issued.token, { issuers, nowMs: 5_000n }).state,
			"stale",
		);
		assert.equal(
			verifyCertificate(issued.token, { issuers, nowMs: 9_000n }).state,
			"expired",
		);
		const current = verifyCertificate(issued.token, {
			issuers,
			nowMs: 2_000n,
			notBeforeIssuedAtMs: 1_000n,
		});
		assert.equal(current.ok, true);
		const downgraded = verifyCertificate(issued.token, {
			issuers,
			nowMs: 2_000n,
			notBeforeIssuedAtMs: 1_001n,
		});
		assert.equal(downgraded.reason, "timestamp_downgrade");
	});

	it("meets a 4-hop swarm on the weakest link and rejects a 5th hop", () => {
		const keys = [0x31, 0x32, 0x33, 0x34, 0x35].map((byte) => agent(byte));
		const root = issueRoot(keys[0]?.publicKeyBytes ?? new Uint8Array(), {
			capabilities: ["alpha", "beta", "gamma"],
			usdCap: 5_000_000n,
		});
		const plan = [
			{
				tier: 7,
				caps: ["alpha", "gamma"],
				usd: 4_000_000n,
				fresh: 4_800n,
				exp: 8_000n,
			},
			{ tier: 6, caps: ["alpha"], usd: 1_000_000n, fresh: 4_500n, exp: 7_000n },
			{ tier: 3, caps: ["alpha"], usd: 400_000n, fresh: 4_200n, exp: 6_000n },
			{ tier: 1, caps: ["alpha"], usd: 100_000n, fresh: 4_000n, exp: 5_500n },
		];
		const chain: CertView[] = [root.view];
		let parent: CertView = root.view;
		let parentKey = keys[0]?.privateKey ?? "";
		for (let index = 0; index < plan.length; index += 1) {
			const hop = plan[index];
			const key = keys[index + 1];
			if (hop === undefined || key === undefined) {
				throw new Error("missing hop");
			}
			const delegated = delegateCertificate({
				parent,
				parentPrivateKey: parentKey,
				agentPublicKey: key.publicKeyBytes,
				tier: hop.tier,
				capabilities: hop.caps,
				products: ["spot"],
				usdCap: hop.usd,
				notionalCap: hop.usd,
				freshUntilMs: hop.fresh,
				expiresAtMs: hop.exp,
				configBytes: new Uint8Array([index + 1]),
				ownerSecret: new Uint8Array([index + 1]),
				claims: [],
				behavior: yes,
				suite: held,
			});
			chain.push(delegated.view);
			parent = delegated.view;
			parentKey = key.privateKey;
		}
		const verified = verifyCertificate(encodeChainToken(chain), {
			issuers,
			nowMs: 2_000n,
		});
		assert.equal(verified.ok, true);
		assert.equal(verified.meet?.hops, 4);
		assert.equal(verified.meet?.tier, 1);
		assert.deepEqual(verified.meet?.capabilities, ["alpha"]);
		assert.deepEqual(verified.meet?.products, ["spot"]);
		assert.equal(verified.meet?.usdCap, 100_000n);
		assert.equal(verified.meet?.freshUntilMs, 4_000n);
		assert.equal(verified.meet?.expiresAtMs, 5_500n);
		const fifth = delegateCertificate({
			parent,
			parentPrivateKey: parentKey,
			agentPublicKey: agent(0x36).publicKeyBytes,
			tier: 1,
			capabilities: ["alpha"],
			products: ["spot"],
			usdCap: 1n,
			notionalCap: 1n,
			freshUntilMs: 3_000n,
			expiresAtMs: 4_000n,
			configBytes: new Uint8Array([9]),
			ownerSecret: new Uint8Array([9]),
			claims: [],
			behavior: yes,
			suite: held,
		});
		assert.throws(
			() => encodeChainToken([...chain, fifth.view]),
			(error: unknown) => error instanceof CertificateError,
		);
		const raw = encodeCbor(
			cMap([
				[0, cInt(1)],
				[1, cInt(1)],
				[2, cArray([...chain, fifth.view].map((view) => signedEnvelope(view)))],
			]),
		);
		assert.equal(
			verifyCertificate(encodeToken(raw), { issuers, nowMs: 2_000n }).reason,
			"malformed",
		);
	});

	it("rejects cap attenuation failures, cycles, and duplicate certificates", () => {
		const parentKey = agent(0x41);
		const childKey = agent(0x42);
		const root = issueRoot(parentKey.publicKeyBytes);
		const child = delegateCertificate({
			parent: root.view,
			parentPrivateKey: parentKey.privateKey,
			agentPublicKey: childKey.publicKeyBytes,
			tier: 4,
			capabilities: ["alpha"],
			products: ["spot"],
			usdCap: 10n,
			notionalCap: 10n,
			freshUntilMs: 4_000n,
			expiresAtMs: 8_000n,
			configBytes: new Uint8Array([2]),
			ownerSecret: new Uint8Array([2]),
			claims: [],
			behavior: yes,
			suite: held,
		});
		assert.throws(
			() =>
				delegateCertificate({
					parent: child.view,
					parentPrivateKey: childKey.privateKey,
					agentPublicKey: agent(0x43).publicKeyBytes,
					tier: 8,
					capabilities: ["alpha"],
					products: ["spot"],
					usdCap: 10n,
					notionalCap: 10n,
					freshUntilMs: 4_000n,
					expiresAtMs: 8_000n,
					configBytes: new Uint8Array([3]),
					ownerSecret: new Uint8Array([3]),
					claims: [],
					behavior: yes,
					suite: held,
				}),
			(error: unknown) =>
				error instanceof CertificateError && error.code === "invalid_input",
		);
		const badBody = cMap([
			[0, cInt(1)],
			[1, cInt(1)],
			[2, cBytes(root.view.certId)],
			[3, cBytes(childKey.publicKeyBytes)],
			[4, cBytes(child.view.agentId)],
			[5, cInt(9)],
			[6, cArray([cText("alpha"), cText("zzz")])],
			[7, cArray([cText("spot")])],
			[8, cInt(9_000_000n)],
			[9, cInt(9_000_000n)],
			[10, cInt(4_000)],
			[11, cInt(8_000)],
			[12, cBytes(child.view.configDriftHash)],
			[13, cBytes(child.view.ownerBinding)],
			[14, cBytes(child.view.claimsRoot)],
			[15, cInt(10_000)],
		]);
		const bodyBytes = encodeCbor(badBody);
		const signature = signDomain(
			parentKey.privateKey,
			DST_DELEGATION,
			bodyBytes,
		);
		const token = encodeToken(
			encodeCbor(
				cMap([
					[0, cInt(1)],
					[1, cInt(1)],
					[
						2,
						cArray([
							signedEnvelope(root.view),
							cMap([
								[0, cInt(1)],
								[1, badBody],
								[2, cBytes(signature)],
							]),
						]),
					],
				]),
			),
		);
		assert.equal(
			verifyCertificate(token, { issuers, nowMs: 2_000n }).reason,
			"attenuation",
		);
		const back = delegateCertificate({
			parent: child.view,
			parentPrivateKey: childKey.privateKey,
			agentPublicKey: parentKey.publicKeyBytes,
			tier: 1,
			capabilities: ["alpha"],
			products: ["spot"],
			usdCap: 1n,
			notionalCap: 1n,
			freshUntilMs: 3_000n,
			expiresAtMs: 4_000n,
			configBytes: new Uint8Array([4]),
			ownerSecret: new Uint8Array([4]),
			claims: [],
			behavior: yes,
			suite: held,
		});
		assert.equal(
			verifyCertificate(encodeChainToken([root.view, child.view, back.view]), {
				issuers,
				nowMs: 2_000n,
			}).reason,
			"cycle",
		);
		assert.equal(
			verifyCertificate(encodeChainToken([root.view, child.view, child.view]), {
				issuers,
				nowMs: 2_000n,
			}).reason,
			"duplicate",
		);
	});

	it("cascades ancestor revocation and pins snapshot epochs", () => {
		const rootKey = agent(0x51);
		const childKey = agent(0x52);
		const root = issueRoot(rootKey.publicKeyBytes);
		const child = delegateCertificate({
			parent: root.view,
			parentPrivateKey: rootKey.privateKey,
			agentPublicKey: childKey.publicKeyBytes,
			tier: 2,
			capabilities: ["alpha"],
			products: ["spot"],
			usdCap: 10n,
			notionalCap: 10n,
			freshUntilMs: 4_000n,
			expiresAtMs: 8_000n,
			configBytes: new Uint8Array([1]),
			ownerSecret: new Uint8Array([1]),
			claims: [],
			behavior: yes,
			suite: held,
		});
		const chain = [root.view, child.view];
		const snapshot = signRevocationSnapshot({
			issuerId: "issuer",
			issuerKeyId: "ed-1",
			issuerPrivateKey: issuer.privateKey,
			epochMs: 25n,
			revokedIds: [root.view.certId],
		});
		const revoked = verifyCertificate(
			encodeChainToken(chain, {
				snapshot,
				proofs: chain.map((cert) =>
					proveBoundary([root.view.certId], cert.certId),
				),
			}),
			{ issuers, nowMs: 2_000n },
		);
		assert.equal(revoked.state, "revoked");
		const empty = signRevocationSnapshot({
			issuerId: "issuer",
			issuerKeyId: "ed-1",
			issuerPrivateKey: issuer.privateKey,
			epochMs: 10n,
			revokedIds: [],
		});
		const fresh = verifyCertificate(
			encodeChainToken(chain, {
				snapshot: empty,
				proofs: chain.map((cert) => proveBoundary([], cert.certId)),
			}),
			{ issuers, nowMs: 2_000n, requireRevocation: true },
		);
		assert.equal(fresh.state, "fresh");
		const downgraded = verifyCertificate(
			encodeChainToken(chain, {
				snapshot: empty,
				proofs: chain.map((cert) => proveBoundary([], cert.certId)),
			}),
			{
				issuers,
				nowMs: 2_000n,
				notBeforeRevocationEpochMs: 11n,
				pinnedRevocationRoot: empty.root,
			},
		);
		assert.equal(downgraded.reason, "timestamp_downgrade");
		const missing = verifyCertificate(encodeChainToken(chain), {
			issuers,
			nowMs: 2_000n,
			requireRevocation: true,
		});
		assert.equal(missing.reason, "revocation_missing");
		const ids = [root.view.certId, child.view.certId];
		assert.equal(
			evaluateMembership(
				revocationRoot(ids),
				proveBoundary(ids, new Uint8Array(32).fill(7)),
				new Uint8Array(32).fill(7),
			),
			"absent",
		);
		assert.equal(
			evaluateMembership(
				revocationRoot(ids),
				proveBoundary(ids, root.view.certId),
				root.view.certId,
			),
			"present",
		);
	});

	it("checks only requested predicates and keeps prompts out of the certificate", () => {
		const secret = "prompt-weight-operator-7c1e";
		const salt = new Uint8Array(32).fill(6);
		const keys = agent(0x61);
		const issued = issueAgentCertificate({
			issuerId: "issuer",
			issuerKeyId: "ed-1",
			issuerPrivateKey: issuer.privateKey,
			agentPublicKey: keys.publicKeyBytes,
			tier: 1,
			capabilities: ["alpha"],
			products: ["spot"],
			usdCap: 1n,
			notionalCap: 1n,
			issuedAtMs: 1n,
			freshUntilMs: 5n,
			expiresAtMs: 9n,
			configBytes: new TextEncoder().encode(secret),
			ownerSecret: new TextEncoder().encode(secret),
			claims: [{ predicate: "score", salt, value: 10n }],
			behavior: { invoke: () => secret },
			suite: {
				id: "held",
				cases: [{ id: "c", input: secret, expected: secret }],
			},
		});
		const raw = decodeToken(issued.token);
		assert.ok(raw);
		assert.equal(new TextDecoder().decode(raw).includes(secret), false);
		const proof = proveClaim(issued.claims, "score");
		const ok = verifyCertificate(issued.token, {
			issuers,
			nowMs: 2n,
			claims: [{ predicate: "score", salt, value: 10n, proof }],
			configBytes: new TextEncoder().encode(secret),
			ownerSecret: new TextEncoder().encode(secret),
		});
		assert.equal(ok.state, "fresh");
		const wrong = verifyCertificate(issued.token, {
			issuers,
			nowMs: 2n,
			claims: [{ predicate: "score", salt, value: 11n, proof }],
		});
		assert.equal(wrong.reason, "predicate_failed");
		const unchecked = verifyCertificate(issued.token, { issuers, nowMs: 2n });
		assert.equal(unchecked.state, "fresh");
	});
});

describe("v1.1 action proofs and policy", () => {
	it("rejects replay and a proof on the wrong nonce lane", () => {
		const keys = agent(0x71);
		const issued = issueRoot(keys.publicKeyBytes);
		const verified = verifyCertificate(issued.token, {
			issuers,
			nowMs: 2_000n,
		});
		assert.ok(verified.meet);
		const intent = cMap([
			[0, cText("buy")],
			[1, cInt(3n)],
		]);
		const salt = new Uint8Array(32).fill(5);
		const proof = createActionProof({
			privateKey: keys.privateKey,
			chainId: 1n,
			venueId: "venue",
			certId: verified.meet.certId,
			nonce: 4n,
			actionKind: "trade",
			validUntilBlock: 20n,
			intent,
			salt,
		});
		const digest = createHash("sha256")
			.update(encodeCbor(intent))
			.update(salt)
			.digest();
		assert.equal(toHex(proof.payloadDigest), toHex(new Uint8Array(digest)));
		const store = createNonceStore();
		const first = verifyActionProof(proof.envelope, {
			publicKey: keys.publicKeyBytes,
			certId: verified.meet.certId,
			nonceStore: store,
			blockHeight: 20n,
		});
		const replay = verifyActionProof(proof.envelope, {
			publicKey: keys.publicKeyBytes,
			certId: verified.meet.certId,
			nonceStore: store,
		});
		assert.equal(first.ok, true);
		assert.equal(replay.ok, false);
		if (!replay.ok) {
			assert.equal(replay.reason, "replay");
		}
		const crossed = createActionProof({
			privateKey: keys.privateKey,
			chainId: 1n,
			venueId: "venue",
			certId: verified.meet.certId,
			nonce: 4n,
			actionKind: "cancel",
			validUntilBlock: 20n,
			intent,
			salt,
		});
		const otherLane = verifyActionProof(crossed.envelope, {
			publicKey: keys.publicKeyBytes,
			certId: verified.meet.certId,
			nonceStore: store,
		});
		assert.equal(otherLane.ok, true);
		const wrong = createActionProof({
			privateKey: keys.privateKey,
			chainId: 1n,
			venueId: "venue",
			certId: verified.meet.certId,
			nonce: 5n,
			actionKind: "trade",
			nonceLane: 1,
			validUntilBlock: 20n,
			intent,
			salt,
		});
		const lane = verifyActionProof(wrong.envelope, {
			publicKey: keys.publicKeyBytes,
			certId: verified.meet.certId,
		});
		assert.equal(lane.ok, false);
		if (!lane.ok) {
			assert.equal(lane.reason, "wrong_lane");
		}
	});

	it("leaves a nonce unused when the request is denied or the action does not match", () => {
		const keys = agent(0x74);
		const issued = issueRoot(keys.publicKeyBytes);
		const verified = verifyCertificate(issued.token, {
			issuers,
			nowMs: 2_000n,
		});
		assert.ok(verified.meet);
		const intent = cMap([
			[0, cText("buy")],
			[1, cInt(1n)],
		]);
		const salt = new Uint8Array(32).fill(8);
		const trade = createActionProof({
			privateKey: keys.privateKey,
			chainId: 1n,
			venueId: "venue",
			certId: verified.meet.certId,
			nonce: 11n,
			actionKind: "trade",
			validUntilBlock: 50n,
			intent,
			salt,
		});
		const store = createNonceStore();
		const denied = verifyAgentRequest(
			{
				certificate: issued.token,
				proof: trade.envelope,
				actionKind: "trade",
			},
			{ issuers, nowMs: 5_000n, nonceStore: store },
		);
		assert.equal(denied.allow, false);
		const spentByCancel = verifyAgentRequest(
			{
				certificate: issued.token,
				proof: trade.envelope,
				actionKind: "cancel",
			},
			{ issuers, nowMs: 5_000n, nonceStore: store },
		);
		assert.equal(spentByCancel.allow, true);
		const accepted = verifyAgentRequest(
			{
				certificate: issued.token,
				proof: trade.envelope,
				actionKind: "trade",
			},
			{ issuers, nowMs: 2_000n, nonceStore: store },
		);
		assert.equal(accepted.allow, true);
		assert.equal(accepted.proofOk, true);
		const replay = verifyAgentRequest(
			{
				certificate: issued.token,
				proof: trade.envelope,
				actionKind: "trade",
			},
			{ issuers, nowMs: 2_000n, nonceStore: store },
		);
		assert.equal(replay.allow, false);
		assert.equal(replay.reason, "replay");
	});

	it("never lets stale, expired, revoked, or missing certificates block cancels or closeouts", () => {
		const states: RequestState[] = ["stale", "expired", "revoked", "missing"];
		const actions: ActionKind[] = ["cancel", "closeout"];
		for (const state of states) {
			for (const action of actions) {
				assert.equal(certBlocksAction(state, action), false);
			}
			assert.equal(certBlocksAction(state, "trade"), true);
		}
		const keys = agent(0x72);
		const issued = issueRoot(keys.publicKeyBytes);
		const missingCancel = verifyAgentRequest(
			{ actionKind: "cancel" },
			{ issuers, nowMs: 2_000n },
		);
		const missingTrade = verifyAgentRequest(
			{ actionKind: "trade" },
			{ issuers, nowMs: 2_000n },
		);
		assert.equal(missingCancel.allow, true);
		assert.equal(missingCancel.blockedByCert, false);
		assert.equal(missingTrade.allow, false);
		assert.equal(
			verifyAgentRequest(
				{ certificate: issued.token, actionKind: "cancel" },
				{ issuers, nowMs: 5_000n },
			).allow,
			true,
		);
		assert.equal(
			verifyAgentRequest(
				{ certificate: issued.token, actionKind: "closeout" },
				{ issuers, nowMs: 9_000n },
			).allow,
			true,
		);
		assert.equal(
			verifyAgentRequest(
				{ certificate: issued.token, actionKind: "trade" },
				{ issuers, nowMs: 5_000n },
			).allow,
			false,
		);
		const snapshot = signRevocationSnapshot({
			issuerId: "issuer",
			issuerKeyId: "ed-1",
			issuerPrivateKey: issuer.privateKey,
			epochMs: 3n,
			revokedIds: [issued.view.certId],
		});
		const revokedToken = encodeChainToken([issued.view], {
			snapshot,
			proofs: [proveBoundary([issued.view.certId], issued.view.certId)],
		});
		assert.equal(
			verifyAgentRequest(
				{ certificate: revokedToken, actionKind: "cancel" },
				{ issuers, nowMs: 2_000n },
			).allow,
			true,
		);
		assert.equal(
			verifyCertificate(revokedToken, { issuers, nowMs: 2_000n }).state,
			"revoked",
		);
	});

	it("exposes HTTP and MCP header helpers", () => {
		const keys = agent(0x73);
		const issued = issueRoot(keys.publicKeyBytes);
		const http = createHttpMiddleware({ issuers, nowMs: 2_000n });
		let continued = false;
		const denied = mockResponse();
		http({ headers: { "agent-action": "trade" } }, denied, () => {
			continued = true;
		});
		assert.equal(continued, false);
		assert.equal(denied.statusCode, 403);
		const allowed = mockResponse();
		let passed = false;
		http({ headers: { "agent-action": "cancel" } }, allowed, () => {
			passed = true;
		});
		assert.equal(passed, true);
		const mcp = createMcpMiddleware({ issuers, nowMs: 2_000n });
		const request: McpLikeRequest = {
			params: {
				_meta: {
					"agent-certificate": issued.token,
					"agent-action": "trade",
				},
			},
		};
		const decision = mcp(request);
		assert.equal(decision.allow, false);
		assert.equal(decision.state, "fresh");
		assert.equal(request.agentCertificate?.proofOk, false);
	});
});

describe("v1.1 issuer jwks and golden vectors", () => {
	it("parses a strict well-known issuer keyset", () => {
		const document = formatIssuerJwks({
			issuerId: "issuer",
			keys: [{ kid: "ed-1", publicKey: issuer.publicKeyBytes }],
		});
		assert.deepEqual(parseIssuerJwks(document).issuerId, "issuer");
		assert.throws(
			() => parseIssuerJwks({ ...document, extra: true }),
			(error: unknown) => error instanceof CertificateError,
		);
	});

	it("self-verifies the committed golden vectors", () => {
		const fresh = buildGoldenVectors();
		const saved = JSON.parse(
			readFileSync(
				new URL("../vectors/v1.1-golden.json", import.meta.url),
				"utf8",
			),
		) as unknown;
		assert.deepEqual(saved, fresh);
		for (const vector of fresh.cbor) {
			const bytes = fromHex(vector.hex);
			assert.equal(toHex(encodeCbor(decodeCanonical(bytes))), vector.hex);
		}
		for (const vector of fresh.ed25519) {
			const bytes = fromHex(vector.hex);
			const reason =
				bytes.length === 64 ? inspectSignature(bytes) : inspectPublicKey(bytes);
			assert.equal(reason, vector.reason);
		}
		const certificate = verifyCertificate(fresh.certificate.token, {
			issuers,
			nowMs: 2_000n,
		});
		assert.equal(certificate.state, "fresh");
		assert.equal(
			toHex(certificate.meet?.certId ?? new Uint8Array()),
			fresh.certificate.certId,
		);
		assert.equal(
			certificate.meet?.behaviorScoreBps,
			fresh.certificate.scoreBps,
		);
		const swarm = verifyCertificate(fresh.swarm.token, {
			issuers,
			nowMs: 2_000n,
		});
		assert.equal(swarm.meet?.hops, fresh.swarm.hops);
		assert.equal(swarm.meet?.tier, fresh.swarm.tier);
		assert.deepEqual(swarm.meet?.capabilities, fresh.swarm.capabilities);
		assert.equal(swarm.meet?.usdCap.toString(), fresh.swarm.usdCap);
		assert.equal(swarm.meet?.behaviorScoreBps, 1666);
		const proof = decodeProof(
			decodeCanonical(fromHex(fresh.merkle.absentProofHex)),
		);
		assert.ok(proof);
		const members = fresh.merkle.members.map((hex) => fromHex(hex));
		assert.equal(toHex(revocationRoot(members)), fresh.merkle.root);
		assert.equal(
			evaluateMembership(
				fromHex(fresh.merkle.root),
				proof,
				fromHex(fresh.merkle.absentTarget),
			),
			"absent",
		);
		assert.equal(
			evaluateMembership(
				fromHex(fresh.merkle.root),
				proveBoundary(members, fromHex(fresh.merkle.presentTarget)),
				fromHex(fresh.merkle.presentTarget),
			),
			"present",
		);
		const revoked = verifyCertificate(fresh.revocation.token, {
			issuers,
			nowMs: 2_000n,
		});
		assert.equal(revoked.state, "revoked");
		const parsed = parseToken(fresh.swarm.token);
		assert.ok(parsed);
		const leaf = parsed.certs[parsed.certs.length - 1];
		assert.ok(leaf);
		const pop = verifyActionProof(fresh.pop.envelope, {
			publicKey: leaf.agentPublicKey,
			certId: fromHex(fresh.pop.certId),
		});
		assert.equal(pop.ok, true);
		const intent = decodeCanonical(fromHex(fresh.pop.intentHex));
		const again = createHash("sha256")
			.update(encodeCbor(intent))
			.update(fromHex(fresh.pop.salt))
			.digest();
		assert.equal(toHex(new Uint8Array(again)), fresh.pop.digest);
	});
});

function mockResponse() {
	return {
		statusCode: 200,
		body: "",
		headers: {} as Record<string, string>,
		setHeader(name: string, value: string) {
			this.headers[name] = value;
		},
		end(body?: string) {
			this.body = body ?? "";
		},
	};
}
