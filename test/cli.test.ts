import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

const cli = new URL("../dist/cli.js", import.meta.url);

type Run = {
	status: number | null;
	stdout: string;
	stderr: string;
};

function run(args: string[]): Run {
	const result = spawnSync(process.execPath, [cli.pathname, ...args], {
		encoding: "utf8",
	});
	return {
		status: result.status,
		stdout: result.stdout,
		stderr: result.stderr,
	};
}

function jsonRun(args: string[]): {
	status: number | null;
	body: Record<string, unknown>;
} {
	const result = run(args);
	return {
		status: result.status,
		body: JSON.parse(result.stdout) as Record<string, unknown>,
	};
}

describe("mergeseal CLI", () => {
	const dir = mkdtempSync(join(tmpdir(), "agent-cert-"));
	const suite = join(dir, "suite.json");
	writeFileSync(
		suite,
		JSON.stringify({
			id: "held",
			cases: [{ id: "one", input: "a", expected: "yes" }],
		}),
	);
	const issuer = jsonRun(["keygen", "--json"]);
	const agents = [0, 1, 2, 3, 4].map(() => jsonRun(["keygen", "--json"]));
	const issuerKey = issuer.body.privateKey;
	const issuerPublic = issuer.body.publicKey;
	assert.equal(typeof issuerKey, "string");
	assert.equal(typeof issuerPublic, "string");
	const jwks = join(dir, "jwks.json");
	writeFileSync(
		jwks,
		JSON.stringify({
			issuer: "issuer",
			keys: [
				{
					kty: "OKP",
					crv: "Ed25519",
					kid: "ed-1",
					use: "sig",
					x: issuerPublic,
				},
			],
		}),
	);
	const rootAgent = agents[0];
	assert.ok(rootAgent);
	const issued = jsonRun([
		"issue",
		"--json",
		"--issuer-id",
		"issuer",
		"--issuer-key-id",
		"ed-1",
		"--issuer-key",
		String(issuerKey),
		"--agent-public-key",
		String(rootAgent.body.publicKey),
		"--tier",
		"9",
		"--capability",
		"alpha",
		"--capability",
		"beta",
		"--capability",
		"gamma",
		"--product",
		"perp",
		"--product",
		"spot",
		"--usd-cap",
		"5000000",
		"--notional-cap",
		"9000000",
		"--issued-at",
		"1000",
		"--fresh-until",
		"5000",
		"--expires-at",
		"9000",
		"--suite",
		suite,
		"--config-hex",
		"01",
		"--owner-secret-hex",
		"09",
	]);

	it("prints keys and rejects a missing command", () => {
		assert.equal(issuer.status, 0);
		assert.equal(typeof issuer.body.publicKey, "string");
		const missing = run([]);
		assert.equal(missing.status, 2);
		assert.match(missing.stderr, /missing command/);
		const unknown = jsonRun(["nope", "--json"]);
		assert.equal(unknown.status, 2);
		assert.equal(unknown.body.ok, false);
	});

	it("issues a certificate and inspects claims, caps, and freshness", () => {
		assert.equal(issued.status, 0);
		assert.equal(issued.body.behaviorScoreBps, 10000);
		const token = String(issued.body.token);
		assert.match(token, /^ac1\./);
		const inspected = jsonRun(["inspect", token, "--now", "2000", "--json"]);
		assert.equal(inspected.status, 0);
		const caps = inspected.body.caps as {
			tier: number;
			capabilities: string[];
			hops: number;
		};
		assert.equal(caps.hops, 0);
		assert.equal(caps.tier, 9);
		assert.deepEqual(caps.capabilities, ["alpha", "beta", "gamma"]);
		const claims = inspected.body.claims as { roots: string[] };
		assert.equal(claims.roots[0]?.length, 64);
		const freshness = inspected.body.freshness as { state: string };
		assert.equal(freshness.state, "fresh");
		const chain = inspected.body.chain as Array<{
			kind: string;
			issuerId?: string;
		}>;
		assert.equal(chain[0]?.kind, "agent");
		assert.equal(chain[0]?.issuerId, "issuer");
		const bad = run(["inspect", "ac1.aaaa", "--json"]);
		assert.equal(bad.status, 1);
	});

	it("delegates a 4-hop swarm and verifies trade against cancel", () => {
		const hops = [
			{
				tier: "7",
				caps: ["alpha", "gamma"],
				usd: "4000000",
				fresh: "4800",
				exp: "8000",
			},
			{
				tier: "6",
				caps: ["alpha"],
				usd: "2000000",
				fresh: "4500",
				exp: "7000",
			},
			{ tier: "4", caps: ["alpha"], usd: "500000", fresh: "4200", exp: "6000" },
			{ tier: "2", caps: ["alpha"], usd: "100000", fresh: "4000", exp: "5500" },
		];
		let token = String(issued.body.token);
		let parentKey = String(rootAgent.body.privateKey);
		for (let index = 0; index < hops.length; index += 1) {
			const hop = hops[index];
			const child = agents[index + 1];
			assert.ok(hop);
			assert.ok(child);
			const delegated = jsonRun([
				"delegate",
				"--json",
				"--parent-token",
				token,
				"--parent-key",
				parentKey,
				"--agent-public-key",
				String(child.body.publicKey),
				"--tier",
				hop.tier,
				...hop.caps.flatMap((cap) => ["--capability", cap]),
				"--product",
				"spot",
				"--usd-cap",
				hop.usd,
				"--notional-cap",
				hop.usd,
				"--fresh-until",
				hop.fresh,
				"--expires-at",
				hop.exp,
				"--suite",
				suite,
				"--config-hex",
				"02",
				"--owner-secret-hex",
				"0a",
			]);
			assert.equal(delegated.status, 0, delegated.body.error as string);
			token = String(delegated.body.token);
			parentKey = String(child.body.privateKey);
		}
		const inspected = jsonRun([
			"inspect",
			token,
			"--now",
			"2000",
			"--json",
			"--issuer-jwks",
			jwks,
		]);
		assert.equal(inspected.status, 0);
		const caps = inspected.body.caps as {
			hops: number;
			tier: number;
			capabilities: string[];
			products: string[];
			usdCap: string;
		};
		assert.equal(caps.hops, 4);
		assert.equal(caps.tier, 2);
		assert.deepEqual(caps.capabilities, ["alpha"]);
		assert.deepEqual(caps.products, ["spot"]);
		assert.equal(caps.usdCap, "100000");
		const freshness = inspected.body.freshness as { state: string };
		assert.equal(freshness.state, "fresh");
		const verified = jsonRun([
			"verify",
			token,
			"--json",
			"--issuer-jwks",
			jwks,
			"--now",
			"2000",
		]);
		assert.equal(verified.status, 0);
		assert.equal(verified.body.state, "fresh");
		const trade = jsonRun([
			"verify",
			token,
			"--json",
			"--issuer-jwks",
			jwks,
			"--now",
			"2000",
			"--action",
			"trade",
		]);
		assert.equal(trade.status, 1);
		assert.equal(trade.body.allow, false);
		const staleCancel = jsonRun([
			"verify",
			token,
			"--json",
			"--issuer-jwks",
			jwks,
			"--now",
			"4000",
			"--action",
			"cancel",
		]);
		assert.equal(staleCancel.status, 0);
		assert.equal(staleCancel.body.allow, true);
		assert.equal(staleCancel.body.state, "stale");
		const staleTrade = jsonRun([
			"verify",
			token,
			"--json",
			"--issuer-jwks",
			jwks,
			"--now",
			"4000",
			"--action",
			"trade",
		]);
		assert.equal(staleTrade.status, 1);
		assert.equal(staleTrade.body.allow, false);
		const chain = inspected.body.chain as Array<{ certId: string }>;
		const leaf = chain[chain.length - 1]?.certId;
		assert.equal(typeof leaf, "string");
		const monotonic = jsonRun([
			"revoke",
			"--json",
			"--issuer-id",
			"issuer",
			"--issuer-key-id",
			"ed-1",
			"--issuer-key",
			String(issuerKey),
			"--epoch",
			"40",
			"--previous-epoch",
			"40",
			"--cert-id",
			String(leaf),
		]);
		assert.equal(monotonic.status, 2);
		const revoked = jsonRun([
			"revoke",
			"--json",
			"--issuer-id",
			"issuer",
			"--issuer-key-id",
			"ed-1",
			"--issuer-key",
			String(issuerKey),
			"--epoch",
			"50",
			"--previous-epoch",
			"40",
			"--cert-id",
			String(leaf),
			"--for-token",
			token,
		]);
		assert.equal(revoked.status, 0);
		const staple = join(dir, "staple.json");
		writeFileSync(staple, JSON.stringify(revoked.body.staple));
		const cancel = jsonRun([
			"verify",
			token,
			"--json",
			"--issuer-jwks",
			jwks,
			"--now",
			"2000",
			"--staple",
			staple,
			"--action",
			"cancel",
		]);
		assert.equal(cancel.status, 0);
		assert.equal(cancel.body.state, "revoked");
		assert.equal(cancel.body.allow, true);
		const blocked = jsonRun([
			"verify",
			token,
			"--json",
			"--issuer-jwks",
			jwks,
			"--now",
			"2000",
			"--staple",
			staple,
			"--action",
			"trade",
		]);
		assert.equal(blocked.status, 1);
		assert.equal(blocked.body.allow, false);
		assert.equal(blocked.body.state, "revoked");
		const pinned = jsonRun([
			"verify",
			String(revoked.body.token),
			"--json",
			"--issuer-jwks",
			jwks,
			"--now",
			"2000",
			"--revocation-root",
			String((revoked.body.snapshot as { root: string }).root),
			"--revocation-epoch",
			"50",
			"--action",
			"closeout",
		]);
		assert.equal(pinned.status, 0);
		assert.equal(pinned.body.state, "revoked");
	});

	it("accepts a bare --as-of-issuance flag", () => {
		const result = run([
			"portable",
			"verify",
			"ac1.not-a-seal",
			"--now",
			"1",
			"--public-key",
			"aa",
			"--as-of-issuance",
		]);
		assert.equal(
			result.stderr.includes("missing value for --as-of-issuance"),
			false,
		);
		assert.notEqual(result.status, 0);
	});
});
