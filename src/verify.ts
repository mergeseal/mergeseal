import { canonicalSigningBytes } from "./canonical.js";
import { importPublicKey, signatureMatches } from "./keys.js";
import {
	assertMaxAge,
	CERTIFICATE_VERSION,
	CertificateError,
	type CertificatePayload,
	isMemberSubjectId,
	isToken,
	parseTimestamp,
	type VerifyFailure,
	type VerifyOptions,
	type VerifyResult,
} from "./types.js";

export function verify(
	certificate: unknown,
	options: VerifyOptions = {},
): VerifyResult {
	const now = options.now ?? new Date();
	if (Number.isNaN(now.getTime())) {
		throw new CertificateError("invalid_input", "verify now is invalid");
	}
	if (
		options.notBeforeIssuedAt !== undefined &&
		Number.isNaN(options.notBeforeIssuedAt.getTime())
	) {
		throw new CertificateError(
			"invalid_input",
			"verify notBeforeIssuedAt is invalid",
		);
	}
	if (options.maxAgeMs !== undefined) {
		assertMaxAge(options.maxAgeMs);
	}

	const parsed = readCertificate(certificate);
	if (parsed === undefined) {
		return { ok: false, reason: "malformed" };
	}

	const freshness = parseTimestamp(parsed.payload.issuedAt)?.toISOString();
	const publicKey = importPublicKey(parsed.publicKey);
	const signed =
		publicKey !== undefined &&
		signatureMatches(publicKey, parsed.bytes, parsed.signature);
	if (!signed) {
		return fail("bad_signature", freshness);
	}

	const semantic = semanticFailure(parsed.payload);
	if (semantic !== undefined) {
		return fail(semantic, freshness);
	}

	const issuedAt = parseTimestamp(parsed.payload.issuedAt);
	const expiresAt = parseTimestamp(parsed.payload.expiresAt);
	if (
		issuedAt === undefined ||
		expiresAt === undefined ||
		expiresAt.getTime() <= issuedAt.getTime()
	) {
		return fail("malformed", freshness);
	}

	if (now.getTime() >= expiresAt.getTime()) {
		return fail("expired", issuedAt.toISOString());
	}
	if (
		options.maxAgeMs !== undefined &&
		now.getTime() - issuedAt.getTime() >= options.maxAgeMs
	) {
		return fail("stale", issuedAt.toISOString());
	}
	if (
		options.notBeforeIssuedAt !== undefined &&
		issuedAt.getTime() < options.notBeforeIssuedAt.getTime()
	) {
		return fail("timestamp_downgrade", issuedAt.toISOString());
	}

	return { ok: true, freshness: issuedAt.toISOString() };
}

function fail(
	reason: VerifyFailure,
	freshness: string | undefined,
): VerifyResult {
	if (freshness === undefined) {
		return { ok: false, reason };
	}
	return { ok: false, reason, freshness };
}

type ParsedCertificate = {
	payload: CertificatePayload;
	publicKey: string;
	signature: string;
	bytes: Uint8Array;
};

function readCertificate(value: unknown): ParsedCertificate | undefined {
	if (!isRecord(value)) {
		return undefined;
	}
	const { payload, publicKey, signature } = value;
	if (
		typeof publicKey !== "string" ||
		typeof signature !== "string" ||
		!isRecord(payload)
	) {
		return undefined;
	}
	const extra = Object.keys(value).filter(
		(key) => key !== "payload" && key !== "publicKey" && key !== "signature",
	);
	if (extra.length > 0) {
		return undefined;
	}
	const typed = readPayload(payload);
	if (typed === undefined) {
		return undefined;
	}
	try {
		return {
			payload: typed,
			publicKey,
			signature,
			bytes: canonicalSigningBytes(typed),
		};
	} catch {
		return undefined;
	}
}

function readPayload(
	value: Record<string, unknown>,
): CertificatePayload | undefined {
	const allowed = new Set([
		"v",
		"kind",
		"subjectId",
		"capabilities",
		"evidence",
		"issuedAt",
		"expiresAt",
		"composition",
	]);
	if (Object.keys(value).some((key) => !allowed.has(key))) {
		return undefined;
	}
	if (
		value.v !== CERTIFICATE_VERSION ||
		(value.kind !== "agent" && value.kind !== "swarm")
	) {
		return undefined;
	}
	if (
		typeof value.subjectId !== "string" ||
		typeof value.issuedAt !== "string" ||
		typeof value.expiresAt !== "string"
	) {
		return undefined;
	}
	if (
		!Array.isArray(value.capabilities) ||
		value.capabilities.some((item) => typeof item !== "string")
	) {
		return undefined;
	}
	const evidence = readEvidence(value.evidence);
	if (evidence === undefined) {
		return undefined;
	}
	const payload: CertificatePayload = {
		v: CERTIFICATE_VERSION,
		kind: value.kind,
		subjectId: value.subjectId,
		capabilities: value.capabilities,
		evidence,
		issuedAt: value.issuedAt,
		expiresAt: value.expiresAt,
	};
	if ("composition" in value) {
		const composition = readComposition(value.composition);
		if (composition === undefined) {
			return undefined;
		}
		payload.composition = composition;
	}
	return payload;
}

function readEvidence(
	value: unknown,
): CertificatePayload["evidence"] | undefined {
	if (!isRecord(value)) {
		return undefined;
	}
	const allowed = new Set(["suiteId", "score", "passed", "total", "cases"]);
	if (Object.keys(value).some((key) => !allowed.has(key))) {
		return undefined;
	}
	if (
		typeof value.suiteId !== "string" ||
		!isInteger(value.score) ||
		!isInteger(value.passed) ||
		!isInteger(value.total)
	) {
		return undefined;
	}
	if (!Array.isArray(value.cases)) {
		return undefined;
	}
	const cases = [];
	for (const item of value.cases) {
		if (
			!isRecord(item) ||
			typeof item.id !== "string" ||
			typeof item.passed !== "boolean"
		) {
			return undefined;
		}
		if (Object.keys(item).some((key) => key !== "id" && key !== "passed")) {
			return undefined;
		}
		cases.push({ id: item.id, passed: item.passed });
	}
	return {
		suiteId: value.suiteId,
		score: value.score,
		passed: value.passed,
		total: value.total,
		cases,
	};
}

function readComposition(
	value: unknown,
): CertificatePayload["composition"] | undefined {
	if (!isRecord(value)) {
		return undefined;
	}
	const allowed = new Set([
		"callerSubjectId",
		"calleeSubjectId",
		"callerScore",
		"calleeScore",
	]);
	if (Object.keys(value).some((key) => !allowed.has(key))) {
		return undefined;
	}
	if (
		typeof value.callerSubjectId !== "string" ||
		typeof value.calleeSubjectId !== "string" ||
		!isInteger(value.callerScore) ||
		!isInteger(value.calleeScore)
	) {
		return undefined;
	}
	return {
		callerSubjectId: value.callerSubjectId,
		calleeSubjectId: value.calleeSubjectId,
		callerScore: value.callerScore,
		calleeScore: value.calleeScore,
	};
}

function semanticFailure(
	payload: CertificatePayload,
): VerifyFailure | undefined {
	if (!isToken(payload.evidence.suiteId)) {
		return "malformed";
	}
	if (
		!isSortedUnique(payload.capabilities) ||
		payload.capabilities.some((item) => !isToken(item))
	) {
		return "malformed";
	}
	const { evidence } = payload;
	if (
		evidence.total < 1 ||
		evidence.total !== evidence.cases.length ||
		evidence.passed < 0 ||
		evidence.passed > evidence.total
	) {
		return "malformed";
	}
	if (evidence.score < 0 || evidence.score > 1000) {
		return "malformed";
	}
	const ids = new Set<string>();
	let passed = 0;
	for (const item of evidence.cases) {
		if (!isToken(item.id) || ids.has(item.id)) {
			return "malformed";
		}
		ids.add(item.id);
		if (item.passed) {
			passed += 1;
		}
	}
	if (
		passed !== evidence.passed ||
		Math.round((passed / evidence.total) * 1000) !== evidence.score
	) {
		return "malformed";
	}
	if (payload.kind === "agent") {
		if (
			!isMemberSubjectId(payload.subjectId) ||
			payload.composition !== undefined
		) {
			return "malformed";
		}
		return undefined;
	}
	if (payload.kind === "swarm") {
		if (
			payload.composition === undefined ||
			payload.evidence.suiteId !== "weakest-link"
		) {
			return "malformed";
		}
		const { callerSubjectId, calleeSubjectId, callerScore, calleeScore } =
			payload.composition;
		if (
			!isMemberSubjectId(callerSubjectId) ||
			!isMemberSubjectId(calleeSubjectId)
		) {
			return "malformed";
		}
		if (payload.subjectId !== `swarm:${callerSubjectId}+${calleeSubjectId}`) {
			return "malformed";
		}
		if (
			callerScore < 0 ||
			callerScore > 1000 ||
			calleeScore < 0 ||
			calleeScore > 1000 ||
			payload.evidence.score !== Math.min(callerScore, calleeScore)
		) {
			return "malformed";
		}
		return undefined;
	}
	const _exhaustive: never = payload.kind;
	return _exhaustive;
}

function isSortedUnique(values: readonly string[]): boolean {
	for (let index = 0; index < values.length; index += 1) {
		const current = values[index];
		const previous = values[index - 1];
		if (
			current === undefined ||
			(previous !== undefined && previous >= current)
		) {
			return false;
		}
	}
	return true;
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isInteger(value: unknown): value is number {
	return typeof value === "number" && Number.isInteger(value);
}
