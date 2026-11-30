import {
	cInt,
	cMap,
	createActionProof,
	createNonceStore,
	cText,
	delegateCertificate,
	encodeChainToken,
	formatIssuerJwks,
	issueAgentCertificate,
	keyPairFromSeed,
	parseIssuerJwks,
	parseToken,
	proveBoundary,
	signRevocationSnapshot,
	verifyAgentRequest,
	verifyCertificate,
} from "./lib/index.js";

const suite = {
	id: "held",
	cases: [{ id: "one", input: "a", expected: "yes" }],
};
const behavior = { invoke: () => "yes" };
const hops = [
	{
		tier: 7,
		caps: ["alpha", "gamma"],
		usd: 4_000_000n,
		fresh: 4800n,
		exp: 8000n,
	},
	{ tier: 6, caps: ["alpha"], usd: 2_000_000n, fresh: 4500n, exp: 7000n },
	{ tier: 4, caps: ["alpha"], usd: 500_000n, fresh: 4200n, exp: 6000n },
	{ tier: 2, caps: ["alpha"], usd: 100_000n, fresh: 4000n, exp: 5500n },
];

function seed(byte) {
	const out = new Uint8Array(32);
	out[0] = byte;
	return out;
}

const issuer = keyPairFromSeed(seed(1));
const agents = [2, 3, 4, 5, 6].map((byte) => keyPairFromSeed(seed(byte)));
const issuerSet = {
	issuerId: "issuer",
	keys: [{ kid: "ed-1", publicKey: issuer.publicKeyBytes }],
};
const issuers = [issuerSet];

const jwksBox = document.querySelector("#jwks");
const tokenBox = document.querySelector("#token");
const nowBox = document.querySelector("#now-ms");
const actionBox = document.querySelector("#action");
const hopsLine = document.querySelector("#hops");
const policy = document.querySelector("#policy-result");
const inspectOut = document.querySelector("#inspect-result");

jwksBox.value = JSON.stringify(formatIssuerJwks(issuerSet), null, 2);

let chain = [];
let privateKeys = [];
let revokedIds = [];
let nonceStore = createNonceStore();

function owner(byte) {
	return new Uint8Array(32).fill(byte);
}

function issue() {
	const agent = agents[0];
	const issued = issueAgentCertificate({
		issuerId: "issuer",
		issuerKeyId: "ed-1",
		issuerPrivateKey: issuer.privateKey,
		agentPublicKey: agent.publicKeyBytes,
		tier: 9,
		capabilities: ["alpha", "beta", "gamma"],
		products: ["perp", "spot"],
		usdCap: 5_000_000n,
		notionalCap: 9_000_000n,
		issuedAtMs: 1000n,
		freshUntilMs: 5000n,
		expiresAtMs: 9000n,
		configBytes: new Uint8Array([1]),
		ownerSecret: owner(9),
		claims: [],
		behavior,
		suite,
	});
	chain = [issued.view];
	privateKeys = [agent.privateKey];
	revokedIds = [];
	nonceStore = createNonceStore();
	nowBox.value = "2000";
	publish(issued.token);
}

function delegate() {
	if (chain.length === 0 || chain.length > hops.length) {
		return;
	}
	const hop = hops[chain.length - 1];
	const child = agents[chain.length];
	const parent = chain[chain.length - 1];
	const parentKey = privateKeys[privateKeys.length - 1];
	const delegated = delegateCertificate({
		parent,
		parentPrivateKey: parentKey,
		agentPublicKey: child.publicKeyBytes,
		tier: hop.tier,
		capabilities: hop.caps,
		products: ["spot"],
		usdCap: hop.usd,
		notionalCap: hop.usd,
		freshUntilMs: hop.fresh,
		expiresAtMs: hop.exp,
		configBytes: new Uint8Array([chain.length + 1]),
		ownerSecret: owner(chain.length + 3),
		claims: [],
		behavior,
		suite,
	});
	chain = [...chain, delegated.view];
	privateKeys = [...privateKeys, child.privateKey];
	publish(currentToken());
}

function markStale() {
	const parsed = parseToken(tokenBox.value);
	if (parsed === undefined) {
		return;
	}
	let fresh = parsed.certs[0].freshUntilMs;
	for (const cert of parsed.certs) {
		if (cert.freshUntilMs < fresh) {
			fresh = cert.freshUntilMs;
		}
	}
	nowBox.value = fresh.toString();
	render();
}

function revokeLeaf() {
	if (chain.length === 0) {
		return;
	}
	const leaf = chain[chain.length - 1];
	revokedIds = [leaf.certId];
	publish(currentToken());
}

function currentToken() {
	const snapshot =
		revokedIds.length === 0
			? undefined
			: signRevocationSnapshot({
					issuerId: "issuer",
					issuerKeyId: "ed-1",
					issuerPrivateKey: issuer.privateKey,
					epochMs: 50n,
					revokedIds,
				});
	if (snapshot === undefined) {
		return encodeChainToken(chain);
	}
	return encodeChainToken(chain, {
		snapshot,
		proofs: chain.map((cert) => proveBoundary(revokedIds, cert.certId)),
	});
}

function publish(token) {
	tokenBox.value = token;
	render();
}

function selectedAction() {
	const value = actionBox.value;
	if (value === "cancel" || value === "closeout" || value === "trade") {
		return value;
	}
	return "trade";
}

function nowMs() {
	return BigInt(nowBox.value || "0");
}

function proofFor(action) {
	const leaf = chain[chain.length - 1];
	const key = privateKeys[privateKeys.length - 1];
	if (
		leaf === undefined ||
		key === undefined ||
		tokenBox.value !== currentToken()
	) {
		return undefined;
	}
	return createActionProof({
		privateKey: key,
		chainId: 1n,
		venueId: "venue",
		certId: leaf.certId,
		nonce: 3n,
		actionKind: action,
		validUntilBlock: 100n,
		intent: cMap([
			[0, cText(action)],
			[1, cInt(1n)],
		]),
		salt: new Uint8Array(32).fill(7),
	}).envelope;
}

function decide(token, action, now, store, withProof) {
	return verifyAgentRequest(
		{
			certificate: token,
			actionKind: action,
			...(withProof ? { proof: proofFor(action) } : {}),
		},
		{ issuers, nowMs: now, ...(store ? { nonceStore: store } : {}) },
	);
}

function render() {
	const token = tokenBox.value.trim();
	const parsed = token === "" ? undefined : parseToken(token);
	hopsLine.textContent =
		parsed === undefined
			? "0 hops"
			: `${Math.max(0, parsed.certs.length - 1)} hops`;
	if (parsed === undefined) {
		inspectOut.textContent = "Token did not parse.";
		return;
	}
	const verified = verifyCertificate(token, {
		issuers: [parseIssuerJwks(JSON.parse(jwksBox.value))],
		nowMs: nowMs(),
	});
	const action = selectedAction();
	const decision = decide(token, action, nowMs(), undefined, true);
	const lines = [
		`state ${verified.state}`,
		`tier ${verified.meet?.tier ?? "-"}`,
		`caps ${(verified.meet?.capabilities ?? []).join(",")}`,
		`claims ${parsed.certs.map((cert) => hex(cert.claimsRoot)).join(" ")}`,
		`${decision.allow ? "allow" : "deny"} ${decision.state} ${action}`,
	];
	inspectOut.textContent = lines.join("\n");
	inspectOut.className = decision.allow ? "allow" : "deny";
}

function hex(bytes) {
	return [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function setPolicy(lines, allow) {
	policy.textContent = lines.join("\n");
	policy.className = allow ? "allow" : "deny";
}

function runDemo() {
	issue();
	delegate();
	delegate();
	delegate();
	delegate();
	const token = tokenBox.value;
	const staleTrade = decide(token, "trade", 4000n, nonceStore, true);
	const freshTrade = decide(token, "trade", 2000n, nonceStore, true);
	const replay = decide(token, "trade", 2000n, nonceStore, true);
	const staleCancel = decide(token, "cancel", 4000n, undefined, false);
	revokeLeaf();
	const revokedCancel = decide(
		tokenBox.value,
		"cancel",
		2000n,
		undefined,
		false,
	);
	const revokedTrade = decide(tokenBox.value, "trade", 2000n, undefined, true);
	nowBox.value = "2000";
	actionBox.value = "cancel";
	const lines = [
		`${chain.length - 1} hops`,
		`stale trade ${staleTrade.allow ? "allow" : "deny"} (nonce kept)`,
		`fresh trade ${freshTrade.allow ? "allow" : "deny"}`,
		`replay ${replay.allow ? "allow" : "deny"} ${replay.reason ?? ""}`.trim(),
		`stale cancel ${staleCancel.allow ? "allow" : "deny"}`,
		`revoked cancel ${revokedCancel.allow ? "allow" : "deny"}`,
		`revoked trade ${revokedTrade.allow ? "allow" : "deny"}`,
	];
	setPolicy(
		lines,
		chain.length === 5 &&
			!staleTrade.allow &&
			freshTrade.allow &&
			!replay.allow &&
			staleCancel.allow &&
			revokedCancel.allow &&
			!revokedTrade.allow,
	);
	render();
}

document.querySelector("#issue").addEventListener("click", () => {
	issue();
	setPolicy(["Issued a root certificate."], true);
});
document.querySelector("#delegate").addEventListener("click", () => {
	delegate();
	setPolicy([`${Math.max(0, chain.length - 1)} hops`], true);
});
document.querySelector("#stale").addEventListener("click", () => {
	markStale();
	setPolicy([`now ${nowBox.value}`], false);
});
document.querySelector("#revoke").addEventListener("click", () => {
	revokeLeaf();
	setPolicy(["Leaf certificate revoked."], false);
});
document.querySelector("#evaluate").addEventListener("click", () => {
	const action = selectedAction();
	const decision = decide(
		tokenBox.value.trim(),
		action,
		nowMs(),
		nonceStore,
		true,
	);
	setPolicy(
		[`${decision.allow ? "allow" : "deny"} ${decision.state} ${action}`],
		decision.allow,
	);
	render();
});
document.querySelector("#inspect").addEventListener("click", render);
document.querySelector("#checks").addEventListener("click", () => {
	runDemo();
});
