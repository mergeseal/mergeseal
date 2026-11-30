import assert from "node:assert/strict";
import { describe, it } from "node:test";

import * as api from "mergeseal/v1";
import {
	type AgentBehavior,
	CERTIFICATE_VERSION,
	type Certificate,
	CertificateError,
	canonicalSigningBytes,
	compose,
	generateKeyPair,
	type HeldOutSuite,
	issue,
	verify,
} from "mergeseal/v1";

const NOW = new Date("2026-03-01T00:00:00.000Z");
const ISSUED = new Date("2026-01-01T00:00:00.000Z");
const EXPIRES = new Date("2026-07-01T00:00:00.000Z");

const suite: HeldOutSuite = {
	id: "held-out",
	cases: [
		{ id: "one", input: "a", expected: "yes" },
		{ id: "two", input: "b", expected: "no" },
	],
};

function answers(map: Record<string, string>): AgentBehavior {
	return { invoke: (input) => map[input] ?? "unknown" };
}

function issueAgent(
	overrides: Partial<Parameters<typeof issue>[0]> = {},
): Certificate {
	const keys = generateKeyPair();
	return issue({
		subjectId: "agent-refund",
		behavior: answers({ a: "yes", b: "no" }),
		capabilities: ["refunds", "billing"],
		suite,
		privateKey: keys.privateKey,
		issuedAt: ISSUED,
		expiresAt: EXPIRES,
		...overrides,
	});
}

describe("mergeseal/v1", () => {
	it("exports the versioned runtime contract", () => {
		assert.equal(CERTIFICATE_VERSION, 1);
		assert.equal(api.CERTIFICATE_VERSION, 1);
		assert.deepEqual(Object.keys(api).sort(), [
			"CERTIFICATE_VERSION",
			"CertificateError",
			"canonicalSigningBytes",
			"compose",
			"generateKeyPair",
			"issue",
			"verify",
		]);
	});

	it("issues a certificate from a held-out suite the subject does not receive", () => {
		const seen: string[] = [];
		const certificate = issueAgent({
			behavior: {
				invoke(input) {
					seen.push(input);
					return input === "a" ? "yes" : "no";
				},
			},
		});
		assert.deepEqual(seen, ["a", "b"]);
		assert.equal(certificate.payload.v, 1);
		assert.equal(certificate.payload.kind, "agent");
		assert.equal(certificate.payload.evidence.suiteId, "held-out");
		assert.equal(certificate.payload.evidence.score, 1000);
		assert.deepEqual(certificate.payload.capabilities, ["billing", "refunds"]);
		const result = verify(certificate, { now: NOW });
		assert.deepEqual(result, { ok: true, freshness: ISSUED.toISOString() });
	});

	it("counts thrown subject behavior as a failed held-out case", () => {
		const certificate = issueAgent({
			behavior: {
				invoke(input) {
					if (input === "b") {
						throw new Error("subject failed");
					}
					return "yes";
				},
			},
		});
		assert.equal(certificate.payload.evidence.passed, 1);
		assert.equal(certificate.payload.evidence.score, 500);
	});

	it("rejects a tampered payload and a bad signature", () => {
		const certificate = issueAgent();
		const tampered = structuredClone(certificate);
		tampered.payload.subjectId = "agent-other";
		const tamperResult = verify(tampered, { now: NOW });
		assert.equal(tamperResult.ok, false);
		if (!tamperResult.ok) {
			assert.equal(tamperResult.reason, "bad_signature");
			assert.equal(tamperResult.freshness, ISSUED.toISOString());
		}

		const broken = structuredClone(certificate);
		const last = broken.signature.slice(-1);
		broken.signature = `${broken.signature.slice(0, -1)}${last === "A" ? "B" : "A"}`;
		const signatureResult = verify(broken, { now: NOW });
		assert.equal(signatureResult.ok, false);
		if (!signatureResult.ok) {
			assert.equal(signatureResult.reason, "bad_signature");
		}
	});

	it("fails closed on expiry, staleness, and timestamp downgrade", () => {
		const certificate = issueAgent();
		const expired = verify(certificate, { now: EXPIRES });
		assert.equal(expired.ok, false);
		if (!expired.ok) {
			assert.equal(expired.reason, "expired");
		}

		const stale = verify(certificate, {
			now: NOW,
			maxAgeMs: 24 * 60 * 60 * 1000,
		});
		assert.equal(stale.ok, false);
		if (!stale.ok) {
			assert.equal(stale.reason, "stale");
			assert.equal(stale.freshness, ISSUED.toISOString());
		}

		const downgraded = verify(certificate, {
			now: NOW,
			notBeforeIssuedAt: new Date("2026-02-01T00:00:00.000Z"),
		});
		assert.equal(downgraded.ok, false);
		if (!downgraded.ok) {
			assert.equal(downgraded.reason, "timestamp_downgrade");
		}

		const current = verify(certificate, {
			now: NOW,
			notBeforeIssuedAt: ISSUED,
		});
		assert.equal(current.ok, true);
	});

	it("rejects malformed certificates", () => {
		const result = verify(
			{ payload: null, publicKey: "", signature: "" },
			{ now: NOW },
		);
		assert.deepEqual(result, { ok: false, reason: "malformed" });
	});

	it("signs canonical bytes independent of key insertion order", () => {
		const certificate = issueAgent();
		const { payload } = certificate;
		const reordered = {
			expiresAt: payload.expiresAt,
			capabilities: payload.capabilities,
			evidence: payload.evidence,
			issuedAt: payload.issuedAt,
			subjectId: payload.subjectId,
			kind: payload.kind,
			v: payload.v,
		};
		assert.deepEqual(
			canonicalSigningBytes(payload),
			canonicalSigningBytes(reordered),
		);
		const again = issueAgent({
			privateKey: generateKeyPair().privateKey,
		});
		assert.notEqual(again.signature, certificate.signature);
		const sameKey = generateKeyPair();
		const first = issueAgent({
			privateKey: sameKey.privateKey,
			subjectId: "agent-same",
		});
		const second = issueAgent({
			privateKey: sameKey.privateKey,
			subjectId: "agent-same",
		});
		assert.equal(first.signature, second.signature);
	});

	it("composes two agents by the weakest link and the swarm verifies", () => {
		const callerKey = generateKeyPair();
		const calleeKey = generateKeyPair();
		const composerKey = generateKeyPair();
		const caller = issue({
			subjectId: "agent-refund",
			behavior: answers({ refund: "30 days", receipt: "yes" }),
			capabilities: ["refunds", "billing", "billing"],
			suite: {
				id: "refund-held-out",
				cases: [
					{ id: "window", input: "refund", expected: "30 days" },
					{ id: "receipt", input: "receipt", expected: "yes" },
				],
			},
			privateKey: callerKey.privateKey,
			issuedAt: new Date("2026-01-01T00:00:00.000Z"),
			expiresAt: new Date("2026-07-01T00:00:00.000Z"),
		});
		const callee = issue({
			subjectId: "agent-billing",
			behavior: answers({ currency: "USD" }),
			capabilities: ["invoices", "billing"],
			suite: {
				id: "billing-held-out",
				cases: [
					{ id: "currency", input: "currency", expected: "USD" },
					{ id: "tax", input: "tax", expected: "on file" },
				],
			},
			privateKey: calleeKey.privateKey,
			issuedAt: new Date("2026-02-01T00:00:00.000Z"),
			expiresAt: new Date("2026-04-01T00:00:00.000Z"),
		});

		assert.equal(caller.payload.evidence.score, 1000);
		assert.equal(callee.payload.evidence.score, 500);

		const swarm = compose({
			caller,
			callee,
			privateKey: composerKey.privateKey,
			now: NOW,
		});
		assert.equal(swarm.payload.kind, "swarm");
		assert.equal(swarm.payload.subjectId, "swarm:agent-refund+agent-billing");
		assert.deepEqual(swarm.payload.capabilities, ["billing"]);
		assert.equal(swarm.payload.evidence.score, 500);
		assert.equal(swarm.payload.evidence.suiteId, "weakest-link");
		assert.equal(swarm.payload.evidence.passed, 1);
		assert.equal(swarm.payload.issuedAt, "2026-01-01T00:00:00.000Z");
		assert.equal(swarm.payload.expiresAt, "2026-04-01T00:00:00.000Z");
		assert.equal(swarm.publicKey, composerKey.publicKey);
		const result = verify(swarm, { now: NOW });
		assert.deepEqual(result, {
			ok: true,
			freshness: "2026-01-01T00:00:00.000Z",
		});

		const tamperedCallee = structuredClone(callee);
		tamperedCallee.payload.evidence.score = 1000;
		assert.throws(
			() =>
				compose({
					caller,
					callee: tamperedCallee,
					privateKey: composerKey.privateKey,
					now: NOW,
				}),
			(error: unknown) =>
				error instanceof CertificateError && error.code === "bad_signature",
		);
	});

	it("uses an empty capability intersection when the agents share none", () => {
		const keys = generateKeyPair();
		const caller = issueAgent({
			subjectId: "agent-caller",
			capabilities: ["refunds"],
			privateKey: keys.privateKey,
		});
		const callee = issueAgent({
			subjectId: "agent-callee",
			capabilities: ["invoices"],
			privateKey: keys.privateKey,
		});
		const swarm = compose({
			caller,
			callee,
			privateKey: keys.privateKey,
			now: NOW,
		});
		assert.deepEqual(swarm.payload.capabilities, []);
		assert.equal(verify(swarm, { now: NOW }).ok, true);
	});
});
