/**
 * in-toto Statement v1 for a receipt whose compact seal already verified.
 * The predicate timestamp is the seal's issuance time as RFC 3339.
 * DSSE is an opt-in envelope. This module does not call Fulcio or Rekor.
 *
 * Copyright 2026 MergeSeal
 * MergeSeal <team@mergeseal.dev>
 */

import { concat, utf8 } from "./v1_1/bytes.js";
import { CertificateError } from "./v1_1/types.js";

export const IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1";
export const MERGESEAL_PREDICATE_TYPE = "https://mergeseal.dev/receipt/v1";
export const DSSE_PAYLOAD_TYPE = "application/vnd.in-toto+json";

const MAX_COMPACT_BYTES = 192;
const MAX_TIER = 7;
const MAX_SAFE = BigInt(Number.MAX_SAFE_INTEGER);
const RFC3339 = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})\.(\d{3})Z$/u;
const BASE64_STD =
	"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64_DEC = new Int16Array(128).fill(-1);
for (let index = 0; index < BASE64_STD.length; index += 1) {
	BASE64_DEC[BASE64_STD.charCodeAt(index)] = index;
}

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

export type DsseSignature = {
	readonly keyid: string;
	readonly sig: string;
};

export type DsseEnvelope = {
	readonly payload: string;
	readonly payloadType: string;
	readonly signatures: readonly [DsseSignature];
};

export type DsseSigner = {
	readonly keyId: string;
	sign(message: Uint8Array): Uint8Array;
};

export type DsseVerifier = {
	verify(message: Uint8Array, signature: Uint8Array, keyId: string): boolean;
};

export function toInTotoStatement(receipt: VerifiedReceipt): InTotoStatement {
	const statement = statementFrom(receipt);
	if (statement === undefined) {
		throw new CertificateError(
			"invalid_input",
			"in-toto statement requires a verified receipt",
		);
	}
	return statement;
}

/**
 * DSSE Pre-Authentication Encoding, version 1.
 * `PAE(type, body) = "DSSEv1" SP LEN(type) SP type SP LEN(body) SP body`.
 */
export function dssePreAuthEncoding(
	payloadType: string,
	payload: Uint8Array,
): Uint8Array {
	const typeBytes = utf8(payloadType);
	const head = utf8(`DSSEv1 ${typeBytes.length} `);
	const mid = utf8(` ${payload.length} `);
	return concat([head, typeBytes, mid, payload]);
}

/** Opt-in. The export command does not call this. */
export function signDsseEnvelope(
	statement: InTotoStatement,
	signer: DsseSigner,
): DsseEnvelope {
	const payload = utf8(canonicalStatementJson(statement));
	const signature = signer.sign(
		dssePreAuthEncoding(DSSE_PAYLOAD_TYPE, payload),
	);
	if (signature.length === 0) {
		throw new CertificateError(
			"invalid_input",
			"DSSE signer returned an empty signature",
		);
	}
	const signed: DsseSignature = {
		keyid: signer.keyId,
		sig: encodeBase64(signature),
	};
	return {
		payload: encodeBase64(payload),
		payloadType: DSSE_PAYLOAD_TYPE,
		signatures: [signed],
	};
}

/**
 * Verifies one signature over the payload bytes, then parses those same bytes.
 * The envelope is not read again after verification.
 */
export function verifyDsseEnvelope(
	envelope: DsseEnvelope,
	verifier: DsseVerifier,
): InTotoStatement {
	if (envelope.payloadType !== DSSE_PAYLOAD_TYPE) {
		throw new CertificateError(
			"invalid_input",
			"DSSE payloadType is not an in-toto statement",
		);
	}
	if (envelope.signatures.length !== 1) {
		throw new CertificateError(
			"invalid_input",
			"DSSE envelope needs one signature",
		);
	}
	const signature = envelope.signatures[0];
	const payload = decodeBase64(envelope.payload);
	const rawSig = decodeBase64(signature.sig);
	if (payload === undefined || rawSig === undefined) {
		throw new CertificateError("invalid_input", "DSSE envelope is not base64");
	}
	const authenticated = dssePreAuthEncoding(envelope.payloadType, payload);
	if (!verifier.verify(authenticated, rawSig, signature.keyid)) {
		throw new CertificateError(
			"bad_signature",
			"DSSE signature did not verify",
		);
	}
	let parsed: unknown;
	try {
		parsed = JSON.parse(
			new TextDecoder("utf-8", { fatal: true }).decode(payload),
		);
	} catch {
		throw new CertificateError(
			"invalid_input",
			"DSSE payload is not a statement",
		);
	}
	const statement = readStatement(parsed);
	if (statement === undefined) {
		throw new CertificateError(
			"invalid_input",
			"DSSE payload is not a MergeSeal receipt",
		);
	}
	return statement;
}

function statementFrom(receipt: VerifiedReceipt): InTotoStatement | undefined {
	if (receipt.verified !== true) {
		return undefined;
	}
	const timestamp = issuedAtRfc3339(receipt.timestamp);
	if (timestamp === undefined || !fieldsOk(receipt)) {
		return undefined;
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
			timestamp,
			compactBytes: receipt.compactBytes,
			token: receipt.token,
		},
	};
}

function canonicalStatementJson(statement: InTotoStatement): string {
	const built = statementFrom({
		verified: true,
		name: statement.subject[0].name,
		digestSha256: statement.subject[0].digest.sha256,
		tier: statement.predicate.tier,
		testCount: statement.predicate.testCount,
		secretsClean: statement.predicate.secretsClean,
		humanCosigned: statement.predicate.humanCosigned,
		issuerId: statement.predicate.issuerId,
		keyId: statement.predicate.keyId,
		timestamp: statement.predicate.timestamp,
		compactBytes: statement.predicate.compactBytes,
		token: statement.predicate.token,
	});
	if (
		built === undefined ||
		statement._type !== IN_TOTO_STATEMENT_TYPE ||
		statement.predicateType !== MERGESEAL_PREDICATE_TYPE
	) {
		throw new CertificateError(
			"invalid_input",
			"DSSE payload is not a MergeSeal receipt",
		);
	}
	return JSON.stringify(built);
}

function readStatement(value: unknown): InTotoStatement | undefined {
	if (!isRecord(value)) {
		return undefined;
	}
	const subject = value.subject;
	const predicate = value.predicate;
	if (
		value._type !== IN_TOTO_STATEMENT_TYPE ||
		value.predicateType !== MERGESEAL_PREDICATE_TYPE ||
		!Array.isArray(subject) ||
		subject.length !== 1 ||
		!isRecord(predicate)
	) {
		return undefined;
	}
	const one = subject[0];
	if (!isRecord(one) || !isRecord(one.digest)) {
		return undefined;
	}
	if (
		typeof one.name !== "string" ||
		typeof one.digest.sha256 !== "string" ||
		typeof predicate.tier !== "number" ||
		typeof predicate.testCount !== "number" ||
		typeof predicate.secretsClean !== "boolean" ||
		typeof predicate.humanCosigned !== "boolean" ||
		typeof predicate.issuerId !== "string" ||
		typeof predicate.keyId !== "string" ||
		typeof predicate.timestamp !== "string" ||
		typeof predicate.compactBytes !== "number" ||
		typeof predicate.token !== "string"
	) {
		return undefined;
	}
	if (!RFC3339.test(predicate.timestamp)) {
		return undefined;
	}
	return statementFrom({
		verified: true,
		name: one.name,
		digestSha256: one.digest.sha256,
		tier: predicate.tier,
		testCount: predicate.testCount,
		secretsClean: predicate.secretsClean,
		humanCosigned: predicate.humanCosigned,
		issuerId: predicate.issuerId,
		keyId: predicate.keyId,
		timestamp: predicate.timestamp,
		compactBytes: predicate.compactBytes,
		token: predicate.token,
	});
}

function fieldsOk(receipt: VerifiedReceipt): boolean {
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
		Number.isInteger(receipt.compactBytes) &&
		receipt.compactBytes >= 1 &&
		receipt.compactBytes <= MAX_COMPACT_BYTES &&
		BigInt(receipt.testCount) <= MAX_SAFE
	);
}

/** Decimal milliseconds, or the canonical `YYYY-MM-DDTHH:mm:ss.sssZ` form. */
function issuedAtRfc3339(value: string): string | undefined {
	if (decimalMillis(value)) {
		const ms = Number(value);
		if (!Number.isSafeInteger(ms) || ms < 0) {
			return undefined;
		}
		const rendered = new Date(ms).toISOString();
		return RFC3339.test(rendered) && Date.parse(rendered) === ms
			? rendered
			: undefined;
	}
	if (!RFC3339.test(value)) {
		return undefined;
	}
	const ms = Date.parse(value);
	if (!Number.isSafeInteger(ms) || ms < 0) {
		return undefined;
	}
	return new Date(ms).toISOString() === value ? value : undefined;
}

function decimalMillis(value: string): boolean {
	if (!/^\d+$/.test(value)) {
		return false;
	}
	if (value.length > 1 && value.startsWith("0")) {
		return false;
	}
	return BigInt(value) < 2n ** 64n;
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function encodeBase64(bytes: Uint8Array): string {
	let out = "";
	let index = 0;
	while (index + 3 <= bytes.length) {
		const chunk =
			((bytes[index] ?? 0) << 16) |
			((bytes[index + 1] ?? 0) << 8) |
			(bytes[index + 2] ?? 0);
		out += base64Char(chunk >> 18);
		out += base64Char(chunk >> 12);
		out += base64Char(chunk >> 6);
		out += base64Char(chunk);
		index += 3;
	}
	const rest = bytes.length - index;
	if (rest === 1) {
		const chunk = (bytes[index] ?? 0) << 16;
		out += base64Char(chunk >> 18);
		out += base64Char(chunk >> 12);
		out += "==";
	} else if (rest === 2) {
		const chunk = ((bytes[index] ?? 0) << 16) | ((bytes[index + 1] ?? 0) << 8);
		out += base64Char(chunk >> 18);
		out += base64Char(chunk >> 12);
		out += base64Char(chunk >> 6);
		out += "=";
	}
	return out;
}

function decodeBase64(input: string): Uint8Array | undefined {
	if (typeof input !== "string") {
		return undefined;
	}
	if (input.length === 0) {
		return new Uint8Array();
	}
	let padding = 0;
	for (let index = input.length - 1; index >= 0; index -= 1) {
		if (input[index] !== "=") {
			break;
		}
		padding += 1;
	}
	if (padding > 2) {
		return undefined;
	}
	const body = input.slice(0, input.length - padding);
	if (body.includes("=")) {
		return undefined;
	}
	let standard = "";
	let sawUrl = false;
	let sawStd = false;
	for (let index = 0; index < body.length; index += 1) {
		const symbol = body[index] ?? "";
		if (symbol === "-" || symbol === "_") {
			sawUrl = true;
			standard += symbol === "-" ? "+" : "/";
			continue;
		}
		if (symbol === "+" || symbol === "/") {
			sawStd = true;
			standard += symbol;
			continue;
		}
		const code = symbol.charCodeAt(0);
		if (code > 127 || (BASE64_DEC[code] ?? -1) < 0) {
			return undefined;
		}
		standard += symbol;
	}
	if (sawUrl && sawStd) {
		return undefined;
	}
	const mod = standard.length % 4;
	if (mod === 1) {
		return undefined;
	}
	const expectedPad = mod === 0 ? 0 : 4 - mod;
	if (padding !== 0 && padding !== expectedPad) {
		return undefined;
	}
	const values = new Uint8Array(standard.length);
	for (let index = 0; index < standard.length; index += 1) {
		const code = standard.charCodeAt(index);
		const decoded = BASE64_DEC[code] ?? -1;
		if (decoded < 0) {
			return undefined;
		}
		values[index] = decoded;
	}
	if (
		expectedPad === 2 &&
		((values[values.length - 1] ?? 0) & 0b001111) !== 0
	) {
		return undefined;
	}
	if (
		expectedPad === 1 &&
		((values[values.length - 1] ?? 0) & 0b000011) !== 0
	) {
		return undefined;
	}
	const out = new Uint8Array(Math.floor((standard.length * 3) / 4));
	let offset = 0;
	let index = 0;
	while (index + 4 <= standard.length) {
		const chunk =
			((values[index] ?? 0) << 18) |
			((values[index + 1] ?? 0) << 12) |
			((values[index + 2] ?? 0) << 6) |
			(values[index + 3] ?? 0);
		out[offset] = (chunk >> 16) & 0xff;
		out[offset + 1] = (chunk >> 8) & 0xff;
		out[offset + 2] = chunk & 0xff;
		offset += 3;
		index += 4;
	}
	if (mod === 2) {
		const chunk =
			((values[index] ?? 0) << 18) | ((values[index + 1] ?? 0) << 12);
		out[offset] = (chunk >> 16) & 0xff;
	} else if (mod === 3) {
		const chunk =
			((values[index] ?? 0) << 18) |
			((values[index + 1] ?? 0) << 12) |
			((values[index + 2] ?? 0) << 6);
		out[offset] = (chunk >> 16) & 0xff;
		out[offset + 1] = (chunk >> 8) & 0xff;
	}
	return out;
}

function base64Char(value: number): string {
	return BASE64_STD[value & 63] ?? "";
}
