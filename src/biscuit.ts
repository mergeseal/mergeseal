/**
 * Biscuit Datalog facts for a result that has already verified.
 * The function refuses a result whose `verified` flag is not true.
 * String terms are escaped so a key id cannot close the fact.
 */

import { CertificateError } from "./v1_1/types.js";

export type VerifiedFacts = {
	readonly verified: true;
	readonly testsPassed: boolean;
	readonly secretsClean: boolean;
	readonly humanCosigned: boolean;
	readonly issuerId: string;
	readonly keyId: string;
};

export function toBiscuitFacts(result: VerifiedFacts): string {
	if (
		result.verified !== true ||
		typeof result.testsPassed !== "boolean" ||
		typeof result.secretsClean !== "boolean" ||
		typeof result.humanCosigned !== "boolean" ||
		typeof result.issuerId !== "string" ||
		typeof result.keyId !== "string"
	) {
		throw new CertificateError(
			"invalid_input",
			"biscuit facts require a verified result",
		);
	}
	const lines = [
		`mergeseal_verified(${bit(true)});`,
		`mergeseal_tests_passed(${bit(result.testsPassed)});`,
		`mergeseal_secrets_clean(${bit(result.secretsClean)});`,
		`mergeseal_human_cosigned(${bit(result.humanCosigned)});`,
		`mergeseal_issuer(${quote(result.issuerId)}, ${quote(result.keyId)});`,
	];
	return lines.join("\n");
}

function bit(value: boolean): "true" | "false" {
	return value ? "true" : "false";
}

function quote(value: string): string {
	return `"${escapeDatalog(value)}"`;
}

function escapeDatalog(value: string): string {
	let out = "";
	for (const symbol of value) {
		switch (symbol) {
			case "\\":
				out += "\\\\";
				break;
			case '"':
				out += '\\"';
				break;
			case "\n":
				out += "\\n";
				break;
			case "\r":
				out += "\\r";
				break;
			case "\t":
				out += "\\t";
				break;
			default: {
				const code = symbol.codePointAt(0) ?? 0;
				if (code < 0x20 || code === 0x7f) {
					throw new CertificateError(
						"invalid_input",
						"biscuit fact string has a control character",
					);
				}
				out += symbol;
				break;
			}
		}
	}
	return out;
}
