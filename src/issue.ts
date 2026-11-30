import { canonicalSigningBytes } from "./canonical.js";
import { importPrivateKey, publicKeyOf, signBytes } from "./keys.js";
import {
	type AgentBehavior,
	assertMemberSubjectId,
	assertToken,
	type Certificate,
	CertificateError,
	type CertificatePayload,
	type Evidence,
	formatTimestamp,
	type HeldOutSuite,
	type IssueOptions,
} from "./types.js";

export function issue(options: IssueOptions): Certificate {
	assertMemberSubjectId(options.subjectId);
	const issuedAt = formatTimestamp(options.issuedAt);
	const expiresAt = formatTimestamp(options.expiresAt);
	if (options.expiresAt.getTime() <= options.issuedAt.getTime()) {
		throw new CertificateError(
			"invalid_input",
			"expiresAt must be after issuedAt",
		);
	}
	const privateKey = importPrivateKey(options.privateKey);
	const payload: CertificatePayload = {
		v: 1,
		kind: "agent",
		subjectId: options.subjectId,
		capabilities: normalizeCapabilities(options.capabilities),
		evidence: runHeldOutSuite(options.behavior, options.suite),
		issuedAt,
		expiresAt,
	};
	return {
		payload,
		publicKey: publicKeyOf(privateKey),
		signature: signBytes(privateKey, canonicalSigningBytes(payload)),
	};
}

export function normalizeCapabilities(values: readonly string[]): string[] {
	const unique = new Set<string>();
	for (const value of values) {
		assertToken(value, "capability");
		unique.add(value);
	}
	return [...unique].sort();
}

export function runHeldOutSuite(
	behavior: AgentBehavior,
	suite: HeldOutSuite,
): Evidence {
	assertToken(suite.id, "suite id");
	if (suite.cases.length === 0) {
		throw new CertificateError(
			"invalid_input",
			"held-out suite must contain at least one case",
		);
	}
	const seen = new Set<string>();
	const cases = suite.cases.map((item) => {
		if (typeof item.input !== "string" || typeof item.expected !== "string") {
			throw new CertificateError(
				"invalid_input",
				"held-out case input and expected must be strings",
			);
		}
		assertToken(item.id, "case id");
		if (seen.has(item.id)) {
			throw new CertificateError(
				"invalid_input",
				`duplicate case id ${item.id}`,
			);
		}
		seen.add(item.id);
		let passed = false;
		try {
			passed = behavior.invoke(item.input) === item.expected;
		} catch {
			passed = false;
		}
		return { id: item.id, passed };
	});
	const passed = cases.filter((item) => item.passed).length;
	return {
		suiteId: suite.id,
		score: evidenceScore(passed, cases.length),
		passed,
		total: cases.length,
		cases,
	};
}

export function evidenceScore(passed: number, total: number): number {
	return Math.round((passed / total) * 1000);
}
