import { canonicalSigningBytes } from "./canonical.js";
import { normalizeCapabilities } from "./issue.js";
import { importPrivateKey, publicKeyOf, signBytes } from "./keys.js";
import {
	assertSubjectId,
	type Certificate,
	CertificateError,
	type CertificatePayload,
	type ComposeOptions,
	type VerifyOptions,
} from "./types.js";
import { verify } from "./verify.js";

const WEAKEST_LINK_SUITE = "weakest-link";

export function compose(options: ComposeOptions): Certificate {
	const verifyOptions: VerifyOptions = { now: options.now ?? new Date() };
	if (options.notBeforeIssuedAt !== undefined) {
		verifyOptions.notBeforeIssuedAt = options.notBeforeIssuedAt;
	}
	if (options.maxAgeMs !== undefined) {
		verifyOptions.maxAgeMs = options.maxAgeMs;
	}

	const callerResult = verify(options.caller, verifyOptions);
	if (!callerResult.ok) {
		throw new CertificateError(
			callerResult.reason,
			`caller certificate failed verification: ${callerResult.reason}`,
		);
	}
	const calleeResult = verify(options.callee, verifyOptions);
	if (!calleeResult.ok) {
		throw new CertificateError(
			calleeResult.reason,
			`callee certificate failed verification: ${calleeResult.reason}`,
		);
	}

	const caller = options.caller.payload;
	const callee = options.callee.payload;
	if (caller.kind !== "agent" || callee.kind !== "agent") {
		throw new CertificateError(
			"invalid_input",
			"compose takes two agent certificates",
		);
	}

	const weaker = weakerEvidence(caller, callee);
	const issuedAt = earlierTimestamp(caller.issuedAt, callee.issuedAt);
	const expiresAt = earlierTimestamp(caller.expiresAt, callee.expiresAt);
	const capabilities = caller.capabilities.filter((capability) =>
		callee.capabilities.includes(capability),
	);
	const subjectId = `swarm:${caller.subjectId}+${callee.subjectId}`;
	assertSubjectId(subjectId);

	const payload: CertificatePayload = {
		v: 1,
		kind: "swarm",
		subjectId,
		capabilities: normalizeCapabilities(capabilities),
		evidence: {
			suiteId: WEAKEST_LINK_SUITE,
			score: Math.min(caller.evidence.score, callee.evidence.score),
			passed: weaker.evidence.passed,
			total: weaker.evidence.total,
			cases: weaker.evidence.cases.map((item) => ({
				id: item.id,
				passed: item.passed,
			})),
		},
		issuedAt,
		expiresAt,
		composition: {
			callerSubjectId: caller.subjectId,
			calleeSubjectId: callee.subjectId,
			callerScore: caller.evidence.score,
			calleeScore: callee.evidence.score,
		},
	};
	const privateKey = importPrivateKey(options.privateKey);
	return {
		payload,
		publicKey: publicKeyOf(privateKey),
		signature: signBytes(privateKey, canonicalSigningBytes(payload)),
	};
}

function earlierTimestamp(left: string, right: string): string {
	if (left < right) {
		return left;
	}
	return right;
}

function weakerEvidence(
	caller: CertificatePayload,
	callee: CertificatePayload,
): CertificatePayload {
	if (caller.evidence.score !== callee.evidence.score) {
		return caller.evidence.score < callee.evidence.score ? caller : callee;
	}
	if (caller.issuedAt !== callee.issuedAt) {
		return caller.issuedAt < callee.issuedAt ? caller : callee;
	}
	return caller;
}
