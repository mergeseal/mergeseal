import {
	type AgentBehavior,
	compose,
	generateKeyPair,
	issue,
	verify,
} from "mergeseal/v1";
import {
	behaviorScoreBps,
	type CertView,
	createActionProof,
	createNonceStore,
	delegateCertificate,
	encodeChainToken,
	issueAgentCertificate,
	keyPairFromSeed,
	proveBoundary,
	signRevocationSnapshot,
	verifyActionProof,
	verifyAgentRequest,
	verifyCertificate,
} from "mergeseal/v1.1";

const now = new Date("2026-03-01T00:00:00.000Z");

function refundAgent(input: string): string {
	if (input === "refund window?") {
		return "30 days";
	}
	if (input === "receipt required?") {
		return "yes";
	}
	return "unknown";
}

function billingAgent(input: string): string {
	if (input === "currency?") {
		return "USD";
	}
	return "unknown";
}

function behavior(fn: (input: string) => string): AgentBehavior {
	return { invoke: fn };
}

const callerKey = generateKeyPair();
const calleeKey = generateKeyPair();
const composerKey = generateKeyPair();

const caller = issue({
	subjectId: "agent-refund",
	behavior: behavior(refundAgent),
	capabilities: ["billing", "refunds"],
	suite: {
		id: "refund-held-out",
		cases: [
			{ id: "window", input: "refund window?", expected: "30 days" },
			{ id: "receipt", input: "receipt required?", expected: "yes" },
		],
	},
	privateKey: callerKey.privateKey,
	issuedAt: new Date("2026-01-01T00:00:00.000Z"),
	expiresAt: new Date("2026-07-01T00:00:00.000Z"),
});

const callee = issue({
	subjectId: "agent-billing",
	behavior: behavior(billingAgent),
	capabilities: ["billing", "invoices"],
	suite: {
		id: "billing-held-out",
		cases: [
			{ id: "currency", input: "currency?", expected: "USD" },
			{ id: "tax", input: "tax id?", expected: "on file" },
		],
	},
	privateKey: calleeKey.privateKey,
	issuedAt: new Date("2026-02-01T00:00:00.000Z"),
	expiresAt: new Date("2026-04-01T00:00:00.000Z"),
});

const callerResult = verify(caller, { now });
const calleeResult = verify(callee, { now });
const swarm = compose({
	caller,
	callee,
	privateKey: composerKey.privateKey,
	now,
});
const swarmResult = verify(swarm, { now });

function line(label: string, value: string): string {
	return `  ${label}: ${value}`;
}

function freshnessOf(result: { ok: boolean; freshness?: string }): string {
	return result.freshness ?? "none";
}

const output = [
	"MergeSeal v1 demo",
	"",
	"issued agent-refund (caller)",
	line("subject", caller.payload.subjectId),
	line("capabilities", caller.payload.capabilities.join(", ")),
	line(
		"evidence",
		`${caller.payload.evidence.score} (${caller.payload.evidence.passed}/${caller.payload.evidence.total}) suite=${caller.payload.evidence.suiteId}`,
	),
	line("freshness", caller.payload.issuedAt),
	line("expires", caller.payload.expiresAt),
	line(
		"verify",
		`${callerResult.ok ? "pass" : "fail"} freshness=${freshnessOf(callerResult)}`,
	),
	"",
	"issued agent-billing (callee)",
	line("subject", callee.payload.subjectId),
	line("capabilities", callee.payload.capabilities.join(", ")),
	line(
		"evidence",
		`${callee.payload.evidence.score} (${callee.payload.evidence.passed}/${callee.payload.evidence.total}) suite=${callee.payload.evidence.suiteId}`,
	),
	line("freshness", callee.payload.issuedAt),
	line("expires", callee.payload.expiresAt),
	line(
		"verify",
		`${calleeResult.ok ? "pass" : "fail"} freshness=${freshnessOf(calleeResult)}`,
	),
	"",
	"composed swarm (agent-refund calls agent-billing)",
	line("subject", swarm.payload.subjectId),
	line("capabilities", swarm.payload.capabilities.join(", ") || "(none)"),
	line("evidence", `${swarm.payload.evidence.score} weakest-link`),
	line("freshness", `${swarm.payload.issuedAt} oldest`),
	line("expires", `${swarm.payload.expiresAt} earliest`),
	line(
		"verify",
		`${swarmResult.ok ? "pass" : "fail"} freshness=${freshnessOf(swarmResult)}`,
	),
];

output.push(...v11Lines());

process.stdout.write(`${output.join("\n")}\n`);

function v11Lines(): string[] {
	const issuer = keyPairFromSeed(seed(1));
	const agents = [2, 3, 4, 5, 6].map((byte) => keyPairFromSeed(seed(byte)));
	const rootKey = agents[0];
	if (rootKey === undefined) {
		throw new Error("missing demo agent");
	}
	const issuers = [
		{
			issuerId: "issuer",
			keys: [{ kid: "ed-1", publicKey: issuer.publicKeyBytes }],
		},
	];
	const behavior = {
		invoke: (input: string) => (input === "a" ? "yes" : "no"),
	};
	const full = {
		id: "held",
		cases: [
			{ id: "one", input: "a", expected: "yes" },
			{ id: "two", input: "b", expected: "no" },
		],
	};
	const partial = {
		id: "partial",
		cases: ["a", "b", "c", "d", "e", "f"].map((id) => ({
			id,
			input: id,
			expected: "yes",
		})),
	};
	const root = issueAgentCertificate({
		issuerId: "issuer",
		issuerKeyId: "ed-1",
		issuerPrivateKey: issuer.privateKey,
		agentPublicKey: rootKey.publicKeyBytes,
		tier: 3,
		capabilities: ["billing", "refunds"],
		products: ["spot"],
		usdCap: 1_500_000n,
		notionalCap: 2_500_000n,
		issuedAtMs: 1_000n,
		freshUntilMs: 5_000n,
		expiresAtMs: 9_000n,
		configBytes: new Uint8Array([1]),
		ownerSecret: new Uint8Array(16).fill(2),
		claims: [],
		behavior,
		suite: full,
	});
	const plan = [
		{
			tier: 3,
			caps: ["billing", "refunds"],
			usd: 1_200_000n,
			fresh: 4_800n,
			exp: 8_000n,
		},
		{ tier: 2, caps: ["refunds"], usd: 800_000n, fresh: 4_500n, exp: 7_000n },
		{ tier: 2, caps: ["refunds"], usd: 400_000n, fresh: 4_200n, exp: 6_500n },
		{ tier: 1, caps: ["refunds"], usd: 100_000n, fresh: 4_000n, exp: 6_000n },
	];
	const chain: CertView[] = [root.view];
	let parent: CertView = root.view;
	let parentKey = rootKey.privateKey;
	for (let index = 0; index < plan.length; index += 1) {
		const hop = plan[index];
		const key = agents[index + 1];
		if (hop === undefined || key === undefined) {
			throw new Error("missing demo hop");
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
			configBytes: new Uint8Array([index + 2]),
			ownerSecret: new Uint8Array(16).fill(index + 3),
			claims: [],
			behavior,
			suite: index === plan.length - 1 ? partial : full,
		});
		chain.push(delegated.view);
		parent = delegated.view;
		parentKey = key.privateKey;
	}
	const now = 2_000n;
	const rootResult = verifyCertificate(root.token, { issuers, nowMs: now });
	const swarmToken = encodeChainToken(chain);
	const swarmResult = verifyCertificate(swarmToken, { issuers, nowMs: now });
	const snapshot = signRevocationSnapshot({
		issuerId: "issuer",
		issuerKeyId: "ed-1",
		issuerPrivateKey: issuer.privateKey,
		epochMs: 8n,
		revokedIds: [root.view.certId],
	});
	const clean = signRevocationSnapshot({
		issuerId: "issuer",
		issuerKeyId: "ed-1",
		issuerPrivateKey: issuer.privateKey,
		epochMs: 9n,
		revokedIds: [],
	});
	const included = verifyCertificate(
		encodeChainToken(chain, {
			snapshot,
			proofs: chain.map((cert) =>
				proveBoundary([root.view.certId], cert.certId),
			),
		}),
		{ issuers, nowMs: now },
	);
	const excluded = verifyCertificate(
		encodeChainToken(chain, {
			snapshot: clean,
			proofs: chain.map((cert) => proveBoundary([], cert.certId)),
		}),
		{ issuers, nowMs: now },
	);
	const leaf = chain[chain.length - 1];
	if (leaf === undefined || swarmResult.meet === undefined) {
		throw new Error("missing demo swarm");
	}
	const intent = { type: "text" as const, value: "buy 1" };
	const salt = new Uint8Array(32).fill(4);
	const proof = createActionProof({
		privateKey: parentKey,
		chainId: 1n,
		venueId: "venue",
		certId: leaf.certId,
		nonce: 1n,
		actionKind: "trade",
		validUntilBlock: 10n,
		intent,
		salt,
	});
	const store = createNonceStore();
	const opened = verifyActionProof(proof.envelope, {
		publicKey: leaf.agentPublicKey,
		certId: leaf.certId,
		nonceStore: store,
	});
	const replay = verifyActionProof(proof.envelope, {
		publicKey: leaf.agentPublicKey,
		certId: leaf.certId,
		nonceStore: store,
	});
	const wrong = createActionProof({
		privateKey: parentKey,
		chainId: 1n,
		venueId: "venue",
		certId: leaf.certId,
		nonce: 2n,
		actionKind: "trade",
		nonceLane: 1,
		validUntilBlock: 10n,
		intent,
		salt,
	});
	const wrongLane = verifyActionProof(wrong.envelope, {
		publicKey: leaf.agentPublicKey,
		certId: leaf.certId,
	});
	const tradeFresh = verifyAgentRequest(
		{
			certificate: swarmToken,
			proof: createActionProof({
				privateKey: parentKey,
				chainId: 1n,
				venueId: "venue",
				certId: leaf.certId,
				nonce: 3n,
				actionKind: "trade",
				validUntilBlock: 10n,
				intent,
				salt,
			}).envelope,
			actionKind: "trade",
		},
		{ issuers, nowMs: now, nonceStore: createNonceStore() },
	);
	const tradeStale = verifyAgentRequest(
		{ certificate: swarmToken, actionKind: "trade" },
		{ issuers, nowMs: swarmResult.meet.freshUntilMs },
	);
	const cancelStale = verifyAgentRequest(
		{ certificate: swarmToken, actionKind: "cancel" },
		{ issuers, nowMs: swarmResult.meet.freshUntilMs },
	);
	const cancelExpired = verifyAgentRequest(
		{ certificate: swarmToken, actionKind: "cancel" },
		{ issuers, nowMs: swarmResult.meet.expiresAtMs },
	);
	const cancelRevoked = verifyAgentRequest(
		{
			certificate: encodeChainToken(chain, {
				snapshot,
				proofs: chain.map((cert) =>
					proveBoundary([root.view.certId], cert.certId),
				),
			}),
			actionKind: "cancel",
		},
		{ issuers, nowMs: now },
	);
	const cancelMissing = verifyAgentRequest(
		{ actionKind: "cancel" },
		{ issuers, nowMs: now },
	);
	const closeoutExpired = verifyAgentRequest(
		{ certificate: swarmToken, actionKind: "closeout" },
		{ issuers, nowMs: swarmResult.meet.expiresAtMs },
	);
	return [
		"",
		"MergeSeal v1.1 demo",
		"",
		"issued root",
		line("tier", String(root.view.tier)),
		line("capabilities", root.view.capabilities.join(", ")),
		line("score", `${root.view.behaviorScoreBps} bps`),
		line("usd cap", root.view.usdCap.toString()),
		line("notional cap", root.view.notionalCap.toString()),
		line("state", rootResult.state),
		"",
		"tdiv score",
		line("passed", "1"),
		line("total", "6"),
		line("bps", String(behaviorScoreBps(1, 6))),
		line("leaf bps", String(leaf.behaviorScoreBps)),
		"",
		"4-hop swarm",
		line("hops", String(swarmResult.meet.hops)),
		line("certs", String(chain.length)),
		line("tier", String(swarmResult.meet.tier)),
		line("capabilities", swarmResult.meet.capabilities.join(", ")),
		line("usd cap", swarmResult.meet.usdCap.toString()),
		line("fresh until", swarmResult.meet.freshUntilMs.toString()),
		line("expires", swarmResult.meet.expiresAtMs.toString()),
		line("state", swarmResult.state),
		"",
		"revocation",
		line("not included", excluded.state),
		line("ancestor included", included.state),
		"",
		"policy",
		line("trade fresh", tradeFresh.allow ? "allow" : "deny"),
		line("trade stale", tradeStale.allow ? "allow" : "deny"),
		line("cancel stale", cancelStale.allow ? "allow" : "deny"),
		line("cancel expired", cancelExpired.allow ? "allow" : "deny"),
		line("cancel revoked", cancelRevoked.allow ? "allow" : "deny"),
		line("cancel missing", cancelMissing.allow ? "allow" : "deny"),
		line("closeout expired", closeoutExpired.allow ? "allow" : "deny"),
		"",
		"action proof",
		line("commit-reveal", opened.ok ? "pass" : "fail"),
		line("replay", replay.ok ? "pass" : "deny"),
		line("wrong lane", wrongLane.ok ? "pass" : "deny"),
	];
}

function seed(byte: number): Uint8Array {
	const out = new Uint8Array(32);
	out[0] = byte;
	return out;
}
