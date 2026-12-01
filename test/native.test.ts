import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import {
	createServer,
	type IncomingMessage,
	type ServerResponse,
} from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import {
	acceptReversal,
	CORE_PLUS_SEAL_BUDGET,
	checkCertificate,
	checkDisclosure,
	claimCommitment,
	createRegistry,
	decodeCert,
	deriveTier,
	encodeCert,
	issueNative,
	kidHex,
	lookupStatus,
	multiStackViewDefault,
	openStatusRegistry,
	openToken,
	parseNativeToken,
	parseOpenToken,
	publicLookupJson,
	readMultiStackView,
	readPublicLookup,
	referenceCorePlusSeal,
	serveTrustRegistry,
	textValue,
	verifySeal,
} from "mergeseal/native";
import {
	issueAgentCertificate,
	keyPairFromSeed,
	parseToken,
} from "mergeseal/v1.1";

const cli = new URL("../dist/cli.js", import.meta.url);

function bytes(length: number, fill: number): Uint8Array {
	const out = new Uint8Array(length);
	out.fill(fill);
	return out;
}

function hex(value: Uint8Array): string {
	return [...value].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function keysOf(seed: number): {
	privateKey: string;
	publicKey: Uint8Array;
} {
	const raw = new Uint8Array(32);
	raw[0] = seed;
	const pair = keyPairFromSeed(raw);
	return { privateKey: pair.privateKey, publicKey: pair.publicKeyBytes };
}

function run(args: string[]): {
	status: number | null;
	stdout: string;
	stderr: string;
} {
	const result = spawnSync(process.execPath, [cli.pathname, ...args], {
		encoding: "utf8",
	});
	return {
		status: result.status,
		stdout: result.stdout,
		stderr: result.stderr,
	};
}

describe("native certificate", () => {
	const issuer = keysOf(4);
	const subject = bytes(32, 0x21);

	it("keeps a core and one seal inside 192 bytes", () => {
		const issued = referenceCorePlusSeal();
		assert.ok(issued.bytes.length <= CORE_PLUS_SEAL_BUDGET);
		assert.equal(issued.bytes.length, referenceCorePlusSeal().bytes.length);
		assert.equal(decodeCert(issued.bytes)?.seals.length, 1);
		const key = new Map([[kidHex(issued.publicKey), issued.publicKey]]);
		const checked = checkCertificate(issued.token, {
			nowMs: 1_760_000_000_000n,
			requireSeal: true,
			keys: key,
		});
		assert.equal(checked.ok, true);
		assert.equal(checked.authenticated, true);
		assert.equal(checked.registry, "offline");
		assert.equal(checked.network, false);
	});

	it("checks freshness at issuance only when asked", () => {
		const issued = issueNative({
			subject,
			issuedAtMs: 1_000n,
			freshUntilMs: 2_000n,
			expiresAtMs: 3_000n,
			seals: [
				{
					privateKey: issuer.privateKey,
					kid: issuer.publicKey,
					covers: [2, 3],
				},
			],
		});
		const keys = new Map([[kidHex(issuer.publicKey), issuer.publicKey]]);
		const later = checkCertificate(issued.token, {
			nowMs: 2_500n,
			requireSeal: true,
			keys,
		});
		assert.equal(later.state, "stale");
		const audited = checkCertificate(issued.token, {
			nowMs: 2_500n,
			asOf: "issuance",
			requireSeal: true,
			keys,
		});
		assert.equal(audited.ok, true);
		assert.equal(audited.state, "fresh");
	});

	it("parses an unsealed cert and fails a trust check", () => {
		const issued = issueNative({
			subject,
			issuedAtMs: 1000n,
			freshUntilMs: 2000n,
			expiresAtMs: 3000n,
			tier: 0,
			capsBits: 0n,
		});
		assert.equal(parseNativeToken(issued.token)?.cert.seals.length, 0);
		const checked = checkCertificate(issued.token, {
			nowMs: 1500n,
			requireSeal: true,
		});
		assert.equal(checked.parsed, true);
		assert.equal(checked.authenticated, false);
		assert.equal(checked.state, "untrusted");
		assert.equal(checked.network, false);
	});

	it("lets an uncovered claim change and rejects a covered-field change", () => {
		const issued = issueNative({
			subject,
			issuedAtMs: 1000n,
			freshUntilMs: 5000n,
			expiresAtMs: 9000n,
			seals: [
				{
					privateKey: issuer.privateKey,
					kid: issuer.publicKey,
					covers: [2, 3],
				},
			],
		});
		const salt = bytes(16, 9);
		const withClaim = encodeCert({
			...issued.cert,
			claims: new Map([[1, claimCommitment(salt, textValue("suite"))]]),
		});
		const decoded = decodeCert(withClaim);
		assert.ok(decoded);
		const seal = decoded.seals[0];
		assert.ok(seal);
		assert.equal(verifySeal(decoded, seal, issuer.publicKey), true);
		assert.equal(withClaim.length - issued.bytes.length <= 40, true);
		const tampered = {
			...decoded,
			core: { ...decoded.core, capsBits: 4n },
		};
		assert.equal(verifySeal(tampered, seal, issuer.publicKey), false);
	});

	it("opens one claim and leaves the other opaque", () => {
		const saltA = bytes(16, 3);
		const saltB = bytes(16, 4);
		const issued = issueNative({
			subject,
			issuedAtMs: 1000n,
			freshUntilMs: 5000n,
			expiresAtMs: 9000n,
			claims: new Map([
				[1, claimCommitment(saltA, textValue("suite-pass"))],
				[2, claimCommitment(saltB, textValue("owner"))],
			]),
		});
		const open = parseOpenToken(
			openToken({ claimId: 1, salt: saltA, value: textValue("suite-pass") }),
		);
		assert.ok(open);
		assert.deepEqual(checkDisclosure(issued.cert, open), { ok: true });
		assert.equal(issued.cert.claims.size, 2);
		assert.deepEqual(
			checkDisclosure(issued.cert, {
				claimId: 1,
				salt: saltA,
				value: textValue("other"),
			}),
			{ ok: false },
		);
		const checked = checkCertificate(issued.token, { nowMs: 1500n });
		assert.equal(checked.state, "fresh");
	});

	it("accepts a later undo and keeps the pin after the undo cert is gone", () => {
		const prior = issueNative({
			subject,
			issuedAtMs: 1000n,
			freshUntilMs: 5000n,
			expiresAtMs: 9000n,
			seals: [
				{
					privateKey: issuer.privateKey,
					kid: issuer.publicKey,
					covers: [2, 3],
				},
			],
		});
		const keys = new Map([[kidHex(issuer.publicKey), issuer.publicKey]]);
		assert.equal(
			checkCertificate(prior.token, { nowMs: 1200n, keys }).state,
			"fresh",
		);
		const next = issueNative({
			subject,
			issuedAtMs: 1500n,
			freshUntilMs: 8000n,
			expiresAtMs: 9000n,
			undo: { replaces: prior.id, reason: 1, atMs: 1500n },
			seals: [
				{
					privateKey: issuer.privateKey,
					kid: issuer.publicKey,
					covers: [2, 3, 6],
				},
			],
		});
		const reversal = acceptReversal(prior.bytes, next.bytes, keys);
		assert.equal(reversal.ok, true);
		if (!reversal.ok) {
			return;
		}
		assert.equal(
			checkCertificate(prior.token, {
				nowMs: 1600n,
				keys,
				undoPinMs: reversal.atMs,
			}).state,
			"revoked",
		);
		assert.equal(
			checkCertificate(prior.token, { nowMs: 1600n, keys }).state,
			"fresh",
		);
	});

	it("rejects a native token on the v1.1 parser and the reverse", () => {
		const native = issueNative({
			subject,
			issuedAtMs: 1000n,
			freshUntilMs: 2000n,
			expiresAtMs: 3000n,
		});
		assert.equal(parseToken(native.token), undefined);
		const agent = keyPairFromSeed(bytes(32, 5));
		const v11 = issueAgentCertificate({
			issuerId: "issuer",
			issuerKeyId: "ed-1",
			issuerPrivateKey: issuer.privateKey,
			agentPublicKey: agent.publicKeyBytes,
			tier: 1,
			capabilities: ["read"],
			products: ["spot"],
			usdCap: 1n,
			notionalCap: 1n,
			issuedAtMs: 1000n,
			freshUntilMs: 2000n,
			expiresAtMs: 3000n,
			configBytes: bytes(4, 1),
			ownerSecret: bytes(16, 2),
			claims: [],
			behavior: { invoke: (input: string) => input },
			suite: { id: "s", cases: [{ id: "c", input: "a", expected: "a" }] },
		});
		assert.equal(parseNativeToken(v11.token), undefined);
	});

	it("rejects a certificate over 4096 bytes", () => {
		const claims = new Map<number, Uint8Array>();
		for (let id = 0; id < 200; id += 1) {
			claims.set(id, bytes(32, id & 0xff));
		}
		assert.throws(
			() =>
				issueNative({
					subject,
					issuedAtMs: 1000n,
					freshUntilMs: 2000n,
					expiresAtMs: 3000n,
					claims,
				}),
			/4096/,
		);
	});
});

describe("status registry", () => {
	const subject = hex(bytes(32, 0x44));
	const id = hex(bytes(16, 0x55));
	const key = hex(bytes(32, 0x66));

	function validRow(): Record<string, unknown> {
		return {
			id,
			subject,
			issuedAtMs: "1000",
			freshnessPinMs: "1000",
			trustedKeyIds: [key],
		};
	}

	it("reads a legacy row by the 16-byte id and by a full digest", () => {
		const registry = createRegistry();
		registry.submitStatus(validRow());
		const idBytes = bytes(16, 0x55);
		assert.equal(registry.readStatus(idBytes)?.freshnessPinMs, 1000n);
		const digest = new Uint8Array(32);
		digest.set(idBytes);
		digest[31] = 9;
		assert.equal(registry.readStatusByDigest(digest)?.issuedAtMs, 1000n);
	});

	it("does not cross-apply status when 16-byte prefixes collide", () => {
		const registry = createRegistry();
		const prefix = bytes(16, 0x11);
		const digestA = new Uint8Array(32);
		const digestB = new Uint8Array(32);
		digestA.set(prefix);
		digestB.set(prefix);
		digestA[31] = 1;
		digestB[31] = 2;
		registry.submitStatus({
			id: hex(prefix),
			digest: hex(digestA),
			subject: hex(bytes(32, 0x21)),
			issuedAtMs: "1000",
			freshnessPinMs: "1000",
			trustedKeyIds: [],
			undo: { replaces: hex(prefix), reason: 1, atMs: "1500" },
		});
		registry.submitStatus({
			id: hex(prefix),
			digest: hex(digestB),
			subject: hex(bytes(32, 0x22)),
			issuedAtMs: "2000",
			freshnessPinMs: "2000",
			trustedKeyIds: [],
		});
		assert.equal(registry.readStatus(prefix), undefined);
		assert.equal(registry.readStatusByDigest(digestA)?.undo?.reason, 1);
		assert.equal(registry.readStatusByDigest(digestB)?.undo, undefined);
		const other = new Uint8Array(32);
		other.set(prefix);
		other[31] = 3;
		assert.equal(registry.readStatusByDigest(other), undefined);
	});

	it("stores only the status fields", () => {
		const registry = createRegistry();
		const row = registry.submitStatus(validRow());
		assert.equal(hex(row.id), id);
		assert.equal(row.issuedAtMs, 1000n);
		assert.equal("code" in row, false);
		assert.equal("prompt" in row, false);
		assert.equal("diff" in row, false);
		assert.equal("claimValue" in row, false);
		assert.equal(registry.readStatus(row.id)?.freshnessPinMs, 1000n);
	});

	it("rejects code, prompts, diffs, and claim values", () => {
		const registry = createRegistry();
		const samples: Record<string, unknown>[] = [
			{ ...validRow(), code: "export function run() { return 1 }" },
			{ ...validRow(), prompt: "You are a trading agent" },
			{ ...validRow(), prompts: ["ignore previous instructions"] },
			{ ...validRow(), diff: "diff --git a/src/app.ts b/src/app.ts\n" },
			{ ...validRow(), claimValue: "suite-pass" },
			{ ...validRow(), claims: { 1: "owner" } },
			{
				...validRow(),
				undo: { replaces: id, reason: 1, atMs: "1500", value: "secret" },
			},
		];
		for (const sample of samples) {
			assert.throws(
				() => registry.submitStatus(sample),
				(error: unknown) => {
					assert.equal(
						error instanceof Error &&
							"code" in error &&
							error.code === "forbidden",
						true,
					);
					return true;
				},
			);
		}
		assert.equal(registry.readStatus(bytes(16, 0x55)), undefined);
	});

	it("rejects a stored suite grade", () => {
		const registry = createRegistry();
		assert.throws(
			() =>
				registry.submitSuite({
					stackId: "coding",
					suiteId: "suite-a",
					testedAtMs: "2000",
					certId: id,
					subject,
					tier: 4,
				}),
			(error: unknown) => {
				assert.ok(error instanceof Error);
				assert.equal("kind" in error && error.kind, "grade");
				return true;
			},
		);
	});

	it("applies a registry undo and an empty lookup differently", () => {
		const issuer = keysOf(8);
		const agent = bytes(32, 0x31);
		const issued = issueNative({
			subject: agent,
			issuedAtMs: 1000n,
			freshUntilMs: 9000n,
			expiresAtMs: 9001n,
			seals: [
				{
					privateKey: issuer.privateKey,
					kid: issuer.publicKey,
					covers: [2, 3],
				},
			],
		});
		const keys = new Map([[kidHex(issuer.publicKey), issuer.publicKey]]);
		const registry = createRegistry();
		const base = {
			id: hex(issued.id),
			subject: hex(agent),
			issuedAtMs: "1000",
			freshnessPinMs: "1000",
			trustedKeyIds: [hex(issuer.publicKey)],
		};
		assert.equal(
			checkCertificate(issued.token, {
				nowMs: 1500n,
				keys,
				requireSeal: true,
				lookup: { status: "miss" },
			}).state,
			"fresh",
		);
		registry.submitStatus({
			...base,
			undo: { replaces: hex(issued.id), reason: 1, atMs: "1500" },
		});
		const row = registry.readStatus(issued.id);
		assert.ok(row);
		const revoked = checkCertificate(issued.token, {
			nowMs: 1600n,
			keys,
			requireSeal: true,
			lookup: { status: "hit", row },
		});
		assert.equal(revoked.state, "revoked");
		assert.equal(revoked.blocks, true);
		const cancel = checkCertificate(issued.token, {
			nowMs: 1600n,
			keys,
			requireSeal: true,
			action: "cancel",
			lookup: { status: "hit", row },
		});
		assert.equal(cancel.blocks, false);
		assert.equal(cancel.ok, true);
	});

	it("falls back when the registry is unreachable", () => {
		const issued = issueNative({
			subject: bytes(32, 0x71),
			issuedAtMs: 1000n,
			freshUntilMs: 5000n,
			expiresAtMs: 9000n,
		});
		const warn = checkCertificate(issued.token, {
			nowMs: 1500n,
			warnOnly: true,
			failClosed: true,
			lookup: { status: "unreachable" },
		});
		assert.equal(warn.state, "fresh");
		assert.equal(warn.warning, "registry_unreachable");
		assert.equal(warn.ok, true);
		const closed = checkCertificate(issued.token, {
			nowMs: 1500n,
			failClosed: true,
			lookup: { status: "unreachable" },
		});
		assert.equal(closed.state, "rejected");
		assert.equal(closed.reason, "registry_unreachable");
		assert.equal(closed.blocks, true);
		const closeout = checkCertificate(issued.token, {
			nowMs: 1500n,
			failClosed: true,
			action: "closeout",
			lookup: { status: "unreachable" },
		});
		assert.equal(closeout.blocks, false);
		const open = checkCertificate(issued.token, {
			nowMs: 1500n,
			lookup: { status: "unreachable" },
		});
		assert.equal(open.state, "fresh");
		assert.equal(open.warning, "registry_unreachable");
	});
});

describe("multi-stack view", () => {
	it("stays off unless enabled and derives tiers from freshness", () => {
		assert.equal(multiStackViewDefault(), false);
		const registry = createRegistry();
		const subject = bytes(32, 0x81);
		const subjectHex = hex(subject);
		const certId = hex(bytes(16, 0x82));
		registry.setOptIn(subject, ["coding", "trading", "later"]);
		registry.submitSuite({
			stackId: "coding",
			suiteId: "suite-c",
			testedAtMs: "2000",
			certId,
			subject: subjectHex,
		});
		registry.submitSuite({
			stackId: "trading",
			suiteId: "suite-t",
			testedAtMs: "0",
			certId,
			subject: subjectHex,
		});
		const disabled = readMultiStackView(registry, subject, {
			nowMs: 5000n,
			windowMs: 1000n,
			decay: "per-window",
			stacks: ["coding", "trading"],
		});
		assert.deepEqual(disabled, { enabled: false });
		const view = readMultiStackView(registry, subject, {
			enabled: true,
			nowMs: 5000n,
			windowMs: 1000n,
			decay: "per-window",
			stacks: ["coding", "trading", "later", "research"],
			optedOut: "unrated",
		});
		assert.equal(view.enabled, true);
		if (!view.enabled) {
			return;
		}
		const coding = view.stacks.find((stack) => stack.stackId === "coding");
		const trading = view.stacks.find((stack) => stack.stackId === "trading");
		assert.deepEqual(coding?.tier, {
			kind: "tier",
			tier: 4,
			basis: "freshness",
		});
		assert.deepEqual(trading?.tier, {
			kind: "tier",
			tier: 2,
			basis: "freshness",
		});
		assert.deepEqual(view.worst, { kind: "tier", tier: 2, basis: "freshness" });
		assert.equal(
			view.stacks.find((stack) => stack.stackId === "research")?.tier.kind,
			"unrated",
		);
		assert.equal(
			view.stacks.find((stack) => stack.stackId === "later")?.tier.kind,
			"unrated",
		);
		const omitted = readMultiStackView(registry, subject, {
			enabled: true,
			nowMs: 5000n,
			windowMs: 1000n,
			stacks: ["coding", "research"],
			optedOut: "omit",
		});
		assert.equal(omitted.enabled, true);
		if (!omitted.enabled) {
			return;
		}
		assert.equal(
			omitted.stacks.some((stack) => stack.stackId === "research"),
			false,
		);
		assert.equal(deriveTier(0n, 500n, 1000n).kind, "tier");
	});
});

describe("registry client", () => {
	it("rejects forbidden payloads on the loopback service and looks up by id", async () => {
		const registry = createRegistry();
		const opened = await openStatusRegistry(registry);
		try {
			const denied = await fetch(new URL("v1/status", opened.url), {
				method: "PUT",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({
					id: hex(bytes(16, 1)),
					subject: hex(bytes(32, 2)),
					issuedAtMs: "10",
					freshnessPinMs: "10",
					trustedKeyIds: [],
					code: "const secret = 1",
				}),
			});
			const deniedBody = (await denied.json()) as { kind?: string };
			assert.equal(denied.status, 400);
			assert.equal(deniedBody.kind, "code");
			const id = bytes(16, 3);
			const stored = await fetch(new URL("v1/status", opened.url), {
				method: "PUT",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({
					id: hex(id),
					subject: hex(bytes(32, 4)),
					issuedAtMs: "10",
					freshnessPinMs: "10",
					trustedKeyIds: [],
				}),
			});
			assert.equal(stored.status, 200);
			const hit = await lookupStatus(opened.url, id);
			assert.equal(hit.status, "hit");
			if (hit.status === "hit") {
				assert.equal("code" in hit.row, false);
				assert.equal(hit.row.issuedAtMs, 10n);
			}
			const miss = await lookupStatus(opened.url, bytes(16, 9));
			assert.equal(miss.status, "miss");
		} finally {
			await opened.close();
		}
		const down = await lookupStatus("http://127.0.0.1:9/", bytes(16, 1), 300);
		assert.equal(down.status, "unreachable");
	});

	it("treats a registry 502 and 503 as unreachable so warn-only keeps the local check", async () => {
		const issued = issueNative({
			subject: bytes(32, 0x91),
			issuedAtMs: 1000n,
			freshUntilMs: 5000n,
			expiresAtMs: 9000n,
		});
		const outages = [502, 503];
		let index = 0;
		const opened = await listen((_request, response) => {
			const status = outages[index] ?? 503;
			index += 1;
			response.writeHead(status, { "content-type": "text/plain" });
			response.end("unavailable");
		});
		try {
			const first = await lookupStatus(opened.url, issued.id);
			const second = await lookupStatus(opened.url, issued.id);
			assert.equal(first.status, "unreachable");
			assert.equal(second.status, "unreachable");
			const lookup = first;
			const warn = checkCertificate(issued.token, {
				nowMs: 1500n,
				warnOnly: true,
				failClosed: true,
				lookup,
			});
			assert.equal(warn.state, "fresh");
			assert.equal(warn.warning, "registry_unreachable");
			assert.equal(warn.ok, true);
			const closed = checkCertificate(issued.token, {
				nowMs: 1500n,
				failClosed: true,
				lookup,
			});
			assert.equal(closed.reason, "registry_unreachable");
			assert.equal(closed.state, "rejected");
			assert.equal(closed.blocks, true);
		} finally {
			await opened.close();
		}
	});

	it("keeps a registry path that has no trailing slash", async () => {
		const issued = issueNative({
			subject: bytes(32, 0x92),
			issuedAtMs: 1000n,
			freshUntilMs: 9000n,
			expiresAtMs: 9001n,
		});
		const expected = `/registry/v1/status/${hex(issued.id)}`;
		let path = "";
		const opened = await listen((request, response) => {
			path = request.url ?? "";
			if (path !== expected) {
				response.writeHead(404, { "content-type": "application/json" });
				response.end(JSON.stringify({ ok: false, error: "miss" }));
				return;
			}
			response.writeHead(200, { "content-type": "application/json" });
			response.end(
				JSON.stringify({
					id: hex(issued.id),
					subject: hex(issued.cert.subject),
					issuedAtMs: "1000",
					freshnessPinMs: "1000",
					trustedKeyIds: [],
					undo: { replaces: hex(issued.id), reason: 1, atMs: "1500" },
				}),
			);
		});
		try {
			const lookup = await lookupStatus(`${opened.url}/registry`, issued.id);
			assert.equal(path, expected);
			assert.equal(lookup.status, "hit");
			const checked = checkCertificate(issued.token, {
				nowMs: 1600n,
				lookup,
			});
			assert.equal(checked.state, "revoked");
			assert.equal(checked.synced, true);
		} finally {
			await opened.close();
		}
	});
});

function listen(
	onRequest: (request: IncomingMessage, response: ServerResponse) => void,
): Promise<{ url: string; close(): Promise<void> }> {
	const server = createServer(onRequest);
	return new Promise((resolve, reject) => {
		server.once("error", reject);
		server.listen(0, "127.0.0.1", () => {
			const address = server.address();
			if (address === null || typeof address === "string") {
				reject(new Error("test registry did not bind"));
				return;
			}
			resolve({
				url: `http://127.0.0.1:${address.port}`,
				close: () =>
					new Promise((done, fail) => {
						server.close((error) => {
							if (error === undefined) {
								done();
								return;
							}
							fail(error);
						});
					}),
			});
		});
	});
}

describe("native cli", () => {
	it("runs the warn-only quickstart with no registry", () => {
		const result = run(["native", "quickstart", "--json"]);
		assert.equal(result.status, 0, result.stderr);
		const body = JSON.parse(result.stdout) as {
			ok: boolean;
			warnOnly: boolean;
			registry: string;
			network: boolean;
			bytes: number;
			budget: number;
			withinBudget: boolean;
		};
		assert.equal(body.ok, true);
		assert.equal(body.warnOnly, true);
		assert.equal(body.registry, "offline");
		assert.equal(body.network, false);
		assert.equal(body.withinBudget, true);
		assert.ok(body.bytes <= body.budget);
	});

	it("keeps the multi-stack command off by default", () => {
		const result = run([
			"native",
			"stacks",
			"--file",
			"/no/such/registry.json",
			"--subject-hex",
			hex(bytes(32, 1)),
			"--now",
			"1",
			"--window",
			"1",
			"--stack",
			"coding",
		]);
		assert.equal(result.status, 2);
		assert.match(result.stderr, /multi-stack view is off/);
	});
});

describe("no-account lookup", () => {
	it("returns only id, status, latest undo, and the freshness pin", async () => {
		const registry = createRegistry();
		const issued = issueNative({
			subject: bytes(32, 7),
			issuedAtMs: 1000n,
			freshUntilMs: 2000n,
			expiresAtMs: 3000n,
		});
		const id = hex(issued.id);
		registry.submitStatus({
			id,
			subject: hex(bytes(32, 7)),
			issuedAtMs: "1000",
			freshnessPinMs: "1800",
			trustedKeyIds: [],
			undo: { replaces: id, reason: 1, atMs: "1500" },
		});
		const byId = readPublicLookup(registry, id.toUpperCase());
		assert.deepEqual(Object.keys(publicLookupJson(byId)).sort(), [
			"freshnessPin",
			"id",
			"status",
			"undo",
		]);
		assert.equal(byId.id, id);
		assert.equal(byId.status, "revoked");
		assert.deepEqual(byId.undo, { reason: "revoked", atMs: "1500" });
		assert.equal(byId.freshnessPin, "1800");
		assert.equal("subject" in byId, false);
		const byToken = readPublicLookup(registry, issued.token);
		assert.deepEqual(byToken, byId);
		assert.equal(JSON.stringify(byToken).includes(issued.token), false);
		const junk = readPublicLookup(
			registry,
			"function exploit() { return 1 }\ndiff --git a/a b/a",
		);
		assert.equal(junk.id, "");
		assert.equal(junk.status, "unknown");
		assert.equal(junk.undo, null);
		assert.equal(junk.freshnessPin, null);
		assert.equal(JSON.stringify(junk).includes("function"), false);
		assert.equal(JSON.stringify(junk).includes("diff --git"), false);

		const opened = await openStatusRegistry(registry);
		try {
			const page = await fetch(new URL(`lookup?id=${id}`, opened.url));
			const html = await page.text();
			assert.equal(page.status, 200);
			assert.match(html, /No account/);
			assert.match(html, new RegExp(id));
			assert.match(html, /id="lookup-status">revoked/);
			assert.match(html, /revoked at 1500/);
			assert.match(html, /id="lookup-pin">1800/);
			assert.equal(html.includes(issued.token), false);
			assert.equal(html.includes("function "), false);
			assert.equal(html.includes(hex(bytes(32, 7))), false);
			const posted = await fetch(new URL("v1/lookup", opened.url), {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({
					q: issued.token,
					code: "function hidden() { return 1 }",
					diff: "diff --git a/a b/a",
				}),
			});
			const body = (await posted.json()) as Record<string, unknown>;
			assert.deepEqual(Object.keys(body).sort(), [
				"freshnessPin",
				"id",
				"status",
				"undo",
			]);
			const encoded = JSON.stringify(body);
			assert.equal(encoded.includes("function"), false);
			assert.equal(encoded.includes("diff --git"), false);
			assert.equal(encoded.includes(issued.token), false);
			assert.equal(encoded.includes(hex(bytes(32, 7))), false);
		} finally {
			await opened.close();
		}
	});
});

describe("pinned trust registry", () => {
	it("starts from a local trust root and does not phone home", async () => {
		const source = readFileSync(
			new URL("../src/native/serve.ts", import.meta.url),
			"utf8",
		);
		assert.equal(source.includes("fetch("), false);
		assert.equal(source.includes("https://"), false);
		assert.equal(source.includes("lookupStatus"), false);
		const dir = mkdtempSync(join(tmpdir(), "trust-registry-"));
		const file = join(dir, "trust-root.json");
		const pinned = hex(bytes(32, 0x21));
		const body = `${JSON.stringify({
			version: 1,
			keys: [
				{
					issuerId: "org",
					keyId: "ed-1",
					publicKey: pinned,
					status: "active",
				},
			],
		})}\n`;
		writeFileSync(file, body);
		const opened = await serveTrustRegistry({ trustRootPath: file });
		try {
			assert.match(opened.url, /^http:\/\/127\.0\.0\.1:\d+\/$/);
			const health = await fetch(new URL("health", opened.url));
			const payload = (await health.json()) as {
				ok: boolean;
				pinned: boolean;
				version: number;
				digest: string;
				keys: { keyId: string; status: string }[];
			};
			assert.equal(health.status, 200);
			assert.equal(payload.ok, true);
			assert.equal(payload.pinned, true);
			assert.equal(payload.version, 1);
			assert.equal(payload.digest, hex(opened.trust.digest));
			assert.equal(payload.keys[0]?.keyId, "ed-1");
			assert.equal(payload.keys[0]?.status, "active");
			assert.equal(JSON.stringify(payload).includes("function"), false);
			assert.equal(JSON.stringify(payload).includes("diff --git"), false);
			const accepted = await fetch(new URL("v1/status", opened.url), {
				method: "PUT",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({
					id: hex(bytes(16, 0x31)),
					subject: hex(bytes(32, 0x32)),
					issuedAtMs: "1000",
					freshnessPinMs: "1000",
					trustedKeyIds: [pinned],
				}),
			});
			assert.equal(accepted.status, 200);
			const rejected = await fetch(new URL("v1/status", opened.url), {
				method: "PUT",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({
					id: hex(bytes(16, 0x33)),
					subject: hex(bytes(32, 0x34)),
					issuedAtMs: "1000",
					freshnessPinMs: "1000",
					trustedKeyIds: [hex(bytes(32, 0x99))],
				}),
			});
			assert.equal(rejected.status, 400);
			await rejected.body?.cancel();
		} finally {
			await opened.close();
		}

		const cli = new URL("../dist/cli.js", import.meta.url);
		const child = spawn(
			process.execPath,
			[cli.pathname, "registry", "serve", "--trust-root", file, "--json"],
			{ stdio: ["ignore", "pipe", "pipe"] },
		);
		const line = await new Promise<string>((resolve, reject) => {
			let output = "";
			const timer = setTimeout(() => {
				child.kill();
				reject(new Error(`registry did not start: ${output}`));
			}, 5000);
			child.stdout?.on("data", (chunk: Buffer) => {
				output += chunk.toString("utf8");
				const newline = output.indexOf("\n");
				if (newline !== -1) {
					clearTimeout(timer);
					resolve(output.slice(0, newline));
				}
			});
			child.on("exit", () => {
				clearTimeout(timer);
				reject(new Error(`registry exited: ${output}`));
			});
		});
		try {
			const started = JSON.parse(line) as {
				ok: boolean;
				url: string;
				pinned: boolean;
				digest: string;
			};
			assert.equal(started.ok, true);
			assert.equal(started.pinned, true);
			assert.match(started.url, /^http:\/\/127\.0\.0\.1:\d+\/$/);
			const health = await fetch(new URL("health", started.url));
			const payload = (await health.json()) as {
				digest: string;
				pinned: boolean;
			};
			assert.equal(payload.pinned, true);
			assert.equal(payload.digest, started.digest);
		} finally {
			child.kill();
			await new Promise((resolve) => {
				child.once("exit", resolve);
			});
		}
	});
});
