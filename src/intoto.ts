/**
 * in-toto Statement v1 for a receipt whose compact seal already verified.
 * This module does not call Fulcio or Rekor and does not wrap a DSSE envelope.
 */

import { CertificateError } from "./v1_1/types.js";

export const IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1";
export const MERGESEAL_PREDICATE_TYPE = "https://mergeseal.dev/receipt/v1";

const MAX_COMPACT_BYTES = 192;
const MAX_TIER = 7;
const MAX_SAFE = BigInt(Number.MAX_SAFE_INTEGER);

export type VerifiedReceipt = {
	readonly verified: true;
	readonly name: string;
	readonly digestSha256: string;
	readonly tier: number;
	readonly testCount: number;
	readonly secretsClean: boolean;
	readonly humanCosigned: boolean;
	readonly issuerId: string;
	readonly keyId: string;
	readonly timestamp: string;
	readonly compactBytes: number;
	readonly token: string;
};

export type InTotoStatement = {
	readonly _type: typeof IN_TOTO_STATEMENT_TYPE;
	readonly subject: readonly [
		{
			readonly name: string;
			readonly digest: { readonly sha256: string };
		},
	];
	readonly predicateType: typeof MERGESEAL_PREDICATE_TYPE;
	readonly predicate: {
		readonly tier: number;
		readonly testCount: number;
		readonly secretsClean: boolean;
		readonly humanCosigned: boolean;
		readonly issuerId: string;
		readonly keyId: string;
		readonly timestamp: string;
		readonly compactBytes: number;
		readonly token: string;
	};
};

export function toInTotoStatement(receipt: VerifiedReceipt): InTotoStatement {
	if (receipt.verified !== true) {
		throw new CertificateError(
			"invalid_input",
			"in-toto statement requires a verified receipt",
		);
	}
	if (!validReceipt(receipt)) {
		throw new CertificateError(
			"invalid_input",
			"in-toto statement requires a verified receipt",
		);
	}
	return {
		_type: IN_TOTO_STATEMENT_TYPE,
		subject: [
			{
				name: receipt.name,
				digest: { sha256: receipt.digestSha256 },
			},
		],
		predicateType: MERGESEAL_PREDICATE_TYPE,
		predicate: {
			tier: receipt.tier,
			testCount: receipt.testCount,
			secretsClean: receipt.secretsClean,
			humanCosigned: receipt.humanCosigned,
			issuerId: receipt.issuerId,
			keyId: receipt.keyId,
			timestamp: receipt.timestamp,
			compactBytes: receipt.compactBytes,
			token: receipt.token,
		},
	};
}

function timestampOk(value: string): boolean {
	if (!/^\d+$/.test(value)) {
		return false;
	}
	if (value.length > 1 && value.startsWith("0")) {
		return false;
	}
	return BigInt(value) < 2n ** 64n;
}

function validReceipt(receipt: VerifiedReceipt): boolean {
	return (
		typeof receipt.name === "string" &&
		receipt.name.length > 0 &&
		typeof receipt.issuerId === "string" &&
		receipt.issuerId.length > 0 &&
		typeof receipt.keyId === "string" &&
		receipt.keyId.length > 0 &&
		typeof receipt.token === "string" &&
		receipt.token.startsWith("ac1.") &&
		/^[0-9a-f]{64}$/.test(receipt.digestSha256) &&
		Number.isInteger(receipt.tier) &&
		receipt.tier >= 0 &&
		receipt.tier <= MAX_TIER &&
		Number.isSafeInteger(receipt.testCount) &&
		receipt.testCount >= 0 &&
		typeof receipt.secretsClean === "boolean" &&
		typeof receipt.humanCosigned === "boolean" &&
		timestampOk(receipt.timestamp) &&
		Number.isInteger(receipt.compactBytes) &&
		receipt.compactBytes >= 1 &&
		receipt.compactBytes <= MAX_COMPACT_BYTES &&
		BigInt(receipt.testCount) <= MAX_SAFE
	);
}
