/**
 * Shared types for MergeSeal v1.
 * Field rules live in spec/v1.md.
 */

export const CERTIFICATE_VERSION = 1 as const;

export type CertificateVersion = typeof CERTIFICATE_VERSION;

export type CertificateKind = "agent" | "swarm";

export type VerifyFailure =
	| "malformed"
	| "bad_signature"
	| "expired"
	| "stale"
	| "timestamp_downgrade";

export type ErrorCode = VerifyFailure | "invalid_input";

export class CertificateError extends Error {
	readonly code: ErrorCode;

	constructor(code: ErrorCode, message: string) {
		super(message);
		this.name = "CertificateError";
		this.code = code;
	}
}

export type EvidenceCase = {
	id: string;
	passed: boolean;
};

export type Evidence = {
	suiteId: string;
	score: number;
	passed: number;
	total: number;
	cases: EvidenceCase[];
};

export type Composition = {
	callerSubjectId: string;
	calleeSubjectId: string;
	callerScore: number;
	calleeScore: number;
};

export type CertificatePayload = {
	v: CertificateVersion;
	kind: CertificateKind;
	subjectId: string;
	capabilities: string[];
	evidence: Evidence;
	issuedAt: string;
	expiresAt: string;
	composition?: Composition;
};

export type Certificate = {
	payload: CertificatePayload;
	publicKey: string;
	signature: string;
};

export type KeyPair = {
	publicKey: string;
	privateKey: string;
};

export type AgentBehavior = {
	invoke(input: string): string;
};

export type HeldOutCase = {
	id: string;
	input: string;
	expected: string;
};

export type HeldOutSuite = {
	id: string;
	cases: readonly HeldOutCase[];
};

export type IssueOptions = {
	subjectId: string;
	behavior: AgentBehavior;
	capabilities: readonly string[];
	suite: HeldOutSuite;
	privateKey: string;
	issuedAt: Date;
	expiresAt: Date;
};

export type VerifyOptions = {
	now?: Date;
	notBeforeIssuedAt?: Date;
	maxAgeMs?: number;
};

export type VerifyPass = {
	ok: true;
	freshness: string;
};

export type VerifyFail = {
	ok: false;
	reason: VerifyFailure;
	freshness?: string;
};

export type VerifyResult = VerifyPass | VerifyFail;

export type ComposeOptions = {
	caller: Certificate;
	callee: Certificate;
	privateKey: string;
	now?: Date;
	notBeforeIssuedAt?: Date;
	maxAgeMs?: number;
};

const TOKEN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/;
const SUBJECT_ID = /^[A-Za-z0-9][A-Za-z0-9._:+-]{0,200}$/;
const MEMBER_SUBJECT_ID = /^[A-Za-z0-9][A-Za-z0-9._:+-]{0,80}$/;
const TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

export function isToken(value: string): boolean {
	return TOKEN.test(value);
}

export function isSubjectId(value: string): boolean {
	return SUBJECT_ID.test(value);
}

export function isMemberSubjectId(value: string): boolean {
	return MEMBER_SUBJECT_ID.test(value);
}

export function assertToken(value: string, label: string): void {
	if (!isToken(value)) {
		throw new CertificateError(
			"invalid_input",
			`${label} must match ${TOKEN.source}`,
		);
	}
}

export function assertSubjectId(value: string): void {
	if (!isSubjectId(value)) {
		throw new CertificateError(
			"invalid_input",
			`subjectId must match ${SUBJECT_ID.source}`,
		);
	}
}

export function assertMemberSubjectId(value: string): void {
	if (!isMemberSubjectId(value)) {
		throw new CertificateError(
			"invalid_input",
			`subjectId must match ${MEMBER_SUBJECT_ID.source}`,
		);
	}
}

export function formatTimestamp(date: Date): string {
	if (Number.isNaN(date.getTime())) {
		throw new CertificateError("invalid_input", "invalid timestamp");
	}
	return date.toISOString();
}

export function parseTimestamp(value: string): Date | undefined {
	if (!TIMESTAMP.test(value)) {
		return undefined;
	}
	const date = new Date(value);
	if (Number.isNaN(date.getTime()) || date.toISOString() !== value) {
		return undefined;
	}
	return date;
}

export function assertMaxAge(maxAgeMs: number): void {
	if (!Number.isInteger(maxAgeMs) || maxAgeMs < 0) {
		throw new CertificateError(
			"invalid_input",
			"maxAgeMs must be an integer >= 0",
		);
	}
}
