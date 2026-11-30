/**
 * Canonical signing bytes for a v1 payload.
 * Objects use lexicographic UTF-16 key order, no insignificant whitespace,
 * and integers have no exponent or leading zeros.
 */

import { CertificateError, type CertificatePayload } from "./types.js";

type Canonical =
	| string
	| number
	| boolean
	| readonly Canonical[]
	| { readonly [key: string]: Canonical };

export function canonicalSigningBytes(payload: CertificatePayload): Uint8Array {
	return new TextEncoder().encode(canonicalJson(payloadValue(payload)));
}

function payloadValue(payload: CertificatePayload): Canonical {
	const value: Record<string, Canonical> = {
		capabilities: payload.capabilities,
		evidence: {
			cases: payload.evidence.cases.map((item) => ({
				id: item.id,
				passed: item.passed,
			})),
			passed: payload.evidence.passed,
			score: payload.evidence.score,
			suiteId: payload.evidence.suiteId,
			total: payload.evidence.total,
		},
		expiresAt: payload.expiresAt,
		issuedAt: payload.issuedAt,
		kind: payload.kind,
		subjectId: payload.subjectId,
		v: payload.v,
	};
	if (payload.composition !== undefined) {
		value.composition = {
			calleeScore: payload.composition.calleeScore,
			calleeSubjectId: payload.composition.calleeSubjectId,
			callerScore: payload.composition.callerScore,
			callerSubjectId: payload.composition.callerSubjectId,
		};
	}
	return value;
}

function canonicalJson(value: Canonical): string {
	if (typeof value === "string") {
		return JSON.stringify(value);
	}
	if (typeof value === "boolean") {
		return value ? "true" : "false";
	}
	if (typeof value === "number") {
		if (!Number.isInteger(value)) {
			throw new CertificateError(
				"invalid_input",
				"canonical numbers must be integers",
			);
		}
		return String(value);
	}
	if (Array.isArray(value)) {
		return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
	}
	return canonicalObject(value as { readonly [key: string]: Canonical });
}

function canonicalObject(value: { readonly [key: string]: Canonical }): string {
	const keys = Object.keys(value).sort();
	const body = keys
		.map((key) => {
			const item = value[key];
			if (item === undefined) {
				throw new CertificateError(
					"invalid_input",
					`missing canonical field ${key}`,
				);
			}
			return `${JSON.stringify(key)}:${canonicalJson(item)}`;
		})
		.join(",");
	return `{${body}}`;
}
