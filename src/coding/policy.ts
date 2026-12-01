/**
 * Coding policy pack. Signed with the issuer key over canonical CBOR.
 * Allowed path globs, change caps, the required test command, and
 * human keys for protected paths.
 */

import { base64UrlDecodeStrict, base64UrlEncode } from "../v1_1/b64.js";
import { compareBytes } from "../v1_1/bytes.js";
import {
	asArray,
	asBytes,
	asText,
	asUint,
	type Cbor,
	cArray,
	cBytes,
	cInt,
	cMap,
	cText,
	decodeCanonical,
	encodeCbor,
	readMap,
} from "../v1_1/cbor.js";
import { signDomain } from "../v1_1/cert.js";
import { assertToken, sha256 } from "../v1_1/domain.js";
import { verifyMessage } from "../v1_1/ed25519.js";
import type { IssuerKeyset } from "../v1_1/types.js";
import { CertificateError } from "../v1_1/types.js";
import {
	DST_CODING_POLICY,
	type GateReason,
	MAX_COMMAND_LENGTH,
	MAX_GLOB_LENGTH,
	MAX_GLOBS,
	MAX_HUMAN_KEYS,
} from "./domain.js";
import { globMatch } from "./glob.js";
import type { OrgSigner } from "./signer.js";

const POLICY_PREFIX = "acp.";

export type CodingPolicy = {
	readonly policyId: string;
	readonly allowedPaths: readonly string[];
	readonly maxFiles: number;
	readonly maxLines: number;
	readonly testCommand: string;
	readonly lintCommand: string;
	readonly typecheckCommand: string;
	readonly protectedPaths: readonly string[];
	readonly freshWindowMs: bigint;
	readonly issuerId: string;
	readonly issuerKeyId: string;
	readonly humanKeys: readonly Uint8Array[];
	readonly verifyTests: boolean;
	readonly packages: readonly string[];
	readonly testPaths: readonly string[];
};

export type SignedPolicy = {
	readonly policy: CodingPolicy;
	readonly body: Uint8Array;
	readonly signature: Uint8Array;
	readonly digest: Uint8Array;
	readonly token: string;
};

export type PolicyInput = {
	readonly policyId: string;
	readonly allowedPaths: readonly string[];
	readonly protectedPaths: readonly string[];
	readonly maxFiles: number;
	readonly maxLines: number;
	readonly testCommand: string;
	readonly lintCommand?: string;
	readonly typecheckCommand?: string;
	readonly freshWindowMs: bigint;
	readonly issuerId: string;
	readonly issuerKeyId: string;
	readonly issuerPrivateKey?: string;
	readonly issuerSigner?: OrgSigner;
	readonly humanKeys: readonly Uint8Array[];
	readonly verifyTests?: boolean;
	readonly packages?: readonly string[];
	readonly testPaths?: readonly string[];
};

export function signPolicy(input: PolicyInput): SignedPolicy {
	const policy = normalizePolicy(input);
	const body = encodeCbor(policyMap(policy));
	const signature =
		input.issuerSigner !== undefined
			? input.issuerSigner.sign(concatPolicy(body))
			: signDomain(
					requireIssuerKey(input.issuerPrivateKey),
					DST_CODING_POLICY,
					body,
				);
	const envelope = encodeCbor(
		cMap([
			[0, cInt(1)],
			[1, decodeCanonical(body)],
			[2, cBytes(signature)],
		]),
	);
	return {
		policy,
		body,
		signature,
		digest: sha256([body]),
		token: `${POLICY_PREFIX}${base64UrlEncode(envelope)}`,
	};
}

export function openPolicy(
	token: string,
	issuers: readonly IssuerKeyset[],
): SignedPolicy | undefined {
	const raw = unwrap(token);
	if (raw === undefined) {
		return undefined;
	}
	let decoded: Cbor;
	try {
		decoded = decodeCanonical(raw);
	} catch {
		return undefined;
	}
	const envelope = readMap(decoded, [0, 1, 2], [0, 1, 2]);
	if (envelope === undefined || asUint(envelope.get(0)) !== 1n) {
		return undefined;
	}
	const bodyValue = envelope.get(1);
	const signature = asBytes(envelope.get(2), 64);
	if (bodyValue === undefined || signature === undefined) {
		return undefined;
	}
	const body = encodeCbor(bodyValue);
	const policy = readPolicy(bodyValue);
	if (policy === undefined) {
		return undefined;
	}
	const key = findKey(issuers, policy.issuerId, policy.issuerKeyId);
	if (key === undefined || !verifyMessage(key, concatPolicy(body), signature)) {
		return undefined;
	}
	return {
		policy,
		body,
		signature,
		digest: sha256([body]),
		token,
	};
}

export function scopeOf(
	policy: CodingPolicy,
	files: readonly string[],
	lines: number,
): GateReason | undefined {
	if (
		files.length > policy.maxFiles ||
		lines > policy.maxLines ||
		files.length > 256
	) {
		return "out_of_scope";
	}
	for (const file of files) {
		if (!pathAllowed(file) || !matchesAny(policy.allowedPaths, file)) {
			return "out_of_scope";
		}
	}
	return undefined;
}

export function requiresHuman(
	policy: CodingPolicy,
	files: readonly string[],
): boolean {
	return files.some((file) => matchesAny(policy.protectedPaths, file));
}

export function humanKeyMatches(
	policy: CodingPolicy,
	publicKey: Uint8Array,
): boolean {
	return policy.humanKeys.some((key) => compareBytes(key, publicKey) === 0);
}

function normalizePolicy(input: PolicyInput): CodingPolicy {
	assertToken(input.policyId, "policyId");
	assertToken(input.issuerId, "issuerId");
	assertToken(input.issuerKeyId, "issuerKeyId");
	const allowedPaths = normalizeGlobs(input.allowedPaths, "allowedPaths", 1);
	const protectedPaths = normalizeGlobs(
		input.protectedPaths,
		"protectedPaths",
		0,
	);
	if (
		!Number.isSafeInteger(input.maxFiles) ||
		input.maxFiles < 1 ||
		input.maxFiles > 100_000
	) {
		throw new CertificateError("invalid_input", "maxFiles is out of range");
	}
	if (
		!Number.isSafeInteger(input.maxLines) ||
		input.maxLines < 1 ||
		input.maxLines > 10_000_000
	) {
		throw new CertificateError("invalid_input", "maxLines is out of range");
	}
	assertCommand(input.testCommand);
	const lintCommand = optionalCommand(input.lintCommand, "lintCommand");
	const typecheckCommand = optionalCommand(
		input.typecheckCommand,
		"typecheckCommand",
	);
	if (input.freshWindowMs < 1n || input.freshWindowMs >= 2n ** 64n) {
		throw new CertificateError(
			"invalid_input",
			"freshWindowMs must fit in a positive u64",
		);
	}
	if (protectedPaths.length > 0 && input.humanKeys.length === 0) {
		throw new CertificateError(
			"invalid_input",
			"protected paths require a human key",
		);
	}
	return {
		policyId: input.policyId,
		allowedPaths,
		maxFiles: input.maxFiles,
		maxLines: input.maxLines,
		testCommand: input.testCommand,
		lintCommand,
		typecheckCommand,
		protectedPaths,
		freshWindowMs: input.freshWindowMs,
		issuerId: input.issuerId,
		issuerKeyId: input.issuerKeyId,
		humanKeys: normalizeKeys(input.humanKeys),
		verifyTests: input.verifyTests === true,
		packages: normalizeGlobs(input.packages ?? [], "packages", 0),
		testPaths: normalizeGlobs(input.testPaths ?? [], "testPaths", 0),
	};
}

function policyMap(policy: CodingPolicy): Cbor {
	const entries: Array<readonly [number, Cbor]> = [
		[0, cInt(1)],
		[1, cText(policy.policyId)],
		[2, cArray(policy.allowedPaths.map((item) => cText(item)))],
		[3, cInt(policy.maxFiles)],
		[4, cInt(policy.maxLines)],
		[5, cText(policy.testCommand)],
		[6, cArray(policy.protectedPaths.map((item) => cText(item)))],
		[7, cInt(policy.freshWindowMs)],
		[8, cText(policy.issuerId)],
		[9, cText(policy.issuerKeyId)],
		[10, cArray(policy.humanKeys.map((key) => cBytes(key)))],
	];
	if (policy.lintCommand.length > 0) {
		entries.push([11, cText(policy.lintCommand)]);
	}
	if (policy.typecheckCommand.length > 0) {
		entries.push([12, cText(policy.typecheckCommand)]);
	}
	if (policy.verifyTests) {
		entries.push([13, cInt(1)]);
	}
	if (policy.packages.length > 0) {
		entries.push([14, cArray(policy.packages.map((item) => cText(item)))]);
	}
	if (policy.testPaths.length > 0) {
		entries.push([15, cArray(policy.testPaths.map((item) => cText(item)))]);
	}
	return cMap(entries);
}

function readPolicy(value: Cbor): CodingPolicy | undefined {
	const map = readMap(value, [...range(11), 11, 12, 13, 14, 15], range(11));
	if (map === undefined || asUint(map.get(0)) !== 1n) {
		return undefined;
	}
	const policyId = asText(map.get(1));
	const allowed = readTexts(map.get(2), 1);
	const maxFiles = readCount(map.get(3), 100_000);
	const maxLines = readCount(map.get(4), 10_000_000);
	const testCommand = asText(map.get(5));
	const lintCommand = readOptionalCommand(map.get(11));
	const typecheckCommand = readOptionalCommand(map.get(12));
	const protectedPaths = readTexts(map.get(6), 0);
	const freshWindowMs = asUint(map.get(7));
	const issuerId = asText(map.get(8));
	const issuerKeyId = asText(map.get(9));
	const humanKeys = readKeys(map.get(10));
	const verifyTests = readVerifyTests(map.get(13));
	const packages = readPackages(map.get(14));
	const testPaths = readPackages(map.get(15));
	if (
		policyId === undefined ||
		allowed === undefined ||
		maxFiles === undefined ||
		maxLines === undefined ||
		testCommand === undefined ||
		lintCommand === undefined ||
		typecheckCommand === undefined ||
		protectedPaths === undefined ||
		freshWindowMs === undefined ||
		freshWindowMs < 1n ||
		issuerId === undefined ||
		issuerKeyId === undefined ||
		humanKeys === undefined ||
		verifyTests === undefined ||
		packages === undefined ||
		testPaths === undefined ||
		!isToken(policyId) ||
		!isToken(issuerId) ||
		!isToken(issuerKeyId) ||
		!commandOk(testCommand) ||
		(protectedPaths.length > 0 && humanKeys.length === 0)
	) {
		return undefined;
	}
	return {
		policyId,
		allowedPaths: allowed,
		maxFiles,
		maxLines,
		testCommand,
		lintCommand,
		typecheckCommand,
		protectedPaths,
		freshWindowMs,
		issuerId,
		issuerKeyId,
		humanKeys,
		verifyTests,
		packages,
		testPaths,
	};
}

function normalizeGlobs(
	values: readonly string[],
	label: string,
	minimum: number,
): string[] {
	const unique = new Set<string>();
	for (const value of values) {
		if (!globOk(value)) {
			throw new CertificateError("invalid_input", `${label} glob is invalid`);
		}
		unique.add(value);
	}
	if (unique.size < minimum || unique.size > MAX_GLOBS) {
		throw new CertificateError(
			"invalid_input",
			`${label} must contain ${minimum}..${MAX_GLOBS} globs`,
		);
	}
	return [...unique].sort();
}

function normalizeKeys(values: readonly Uint8Array[]): Uint8Array[] {
	if (values.length > MAX_HUMAN_KEYS) {
		throw new CertificateError("invalid_input", "too many human keys");
	}
	const sorted = [...values].sort(compareBytes);
	for (let index = 0; index < sorted.length; index += 1) {
		const key = sorted[index];
		const previous = sorted[index - 1];
		if (key === undefined || key.length !== 32) {
			throw new CertificateError("invalid_input", "human key must be 32 bytes");
		}
		if (previous !== undefined && compareBytes(previous, key) === 0) {
			throw new CertificateError("invalid_input", "duplicate human key");
		}
	}
	return sorted;
}

function readTexts(
	value: Cbor | undefined,
	minimum: number,
): string[] | undefined {
	const items = asArray(value);
	if (
		items === undefined ||
		items.length < minimum ||
		items.length > MAX_GLOBS
	) {
		return undefined;
	}
	const texts: string[] = [];
	for (const item of items) {
		const text = asText(item);
		if (text === undefined || !globOk(text)) {
			return undefined;
		}
		const previous = texts[texts.length - 1];
		if (previous !== undefined && previous >= text) {
			return undefined;
		}
		texts.push(text);
	}
	return texts;
}

function readKeys(value: Cbor | undefined): Uint8Array[] | undefined {
	const items = asArray(value);
	if (items === undefined || items.length > MAX_HUMAN_KEYS) {
		return undefined;
	}
	const keys: Uint8Array[] = [];
	for (const item of items) {
		const key = asBytes(item, 32);
		if (key === undefined) {
			return undefined;
		}
		const previous = keys[keys.length - 1];
		if (previous !== undefined && compareBytes(previous, key) >= 0) {
			return undefined;
		}
		keys.push(key);
	}
	return keys;
}

function readCount(value: Cbor | undefined, max: number): number | undefined {
	const parsed = asUint(value);
	if (parsed === undefined || parsed < 1n || parsed > BigInt(max)) {
		return undefined;
	}
	return Number(parsed);
}

function globOk(value: string): boolean {
	if (
		value.length < 1 ||
		value.length > MAX_GLOB_LENGTH ||
		value.includes("\\")
	) {
		return false;
	}
	return value.split("/").every((part) => part.length > 0 && part !== "..");
}

function assertCommand(value: string): void {
	if (!commandOk(value)) {
		throw new CertificateError("invalid_input", "test command is invalid");
	}
}

function optionalCommand(value: string | undefined, label: string): string {
	const command = value ?? "";
	if (command.length === 0) {
		return "";
	}
	if (!commandOk(command)) {
		throw new CertificateError("invalid_input", `${label} is invalid`);
	}
	return command;
}

function requireIssuerKey(value: string | undefined): string {
	if (value === undefined || value.length === 0) {
		throw new CertificateError("invalid_input", "org signer is missing");
	}
	return value;
}

function readVerifyTests(value: Cbor | undefined): boolean | undefined {
	if (value === undefined) {
		return false;
	}
	return asUint(value) === 1n ? true : undefined;
}

function readPackages(value: Cbor | undefined): string[] | undefined {
	if (value === undefined) {
		return [];
	}
	return readTexts(value, 1);
}

function readOptionalCommand(value: Cbor | undefined): string | undefined {
	if (value === undefined) {
		return "";
	}
	const command = asText(value);
	if (command === undefined || !commandOk(command)) {
		return undefined;
	}
	return command;
}

function commandOk(value: string): boolean {
	return (
		value.length >= 1 &&
		value.length <= MAX_COMMAND_LENGTH &&
		!value.includes("\0")
	);
}

function pathAllowed(file: string): boolean {
	if (
		file.length < 1 ||
		file.length > 512 ||
		file.startsWith("/") ||
		file.includes("\\") ||
		file.includes("\0")
	) {
		return false;
	}
	return file.split("/").every((part) => part.length > 0 && part !== "..");
}

function matchesAny(globs: readonly string[], file: string): boolean {
	return globs.some((pattern) => globMatch(pattern, file));
}

function findKey(
	issuers: readonly IssuerKeyset[],
	issuerId: string,
	keyId: string,
): Uint8Array | undefined {
	for (const issuer of issuers) {
		if (issuer.issuerId !== issuerId) {
			continue;
		}
		for (const key of issuer.keys) {
			if (key.kid === keyId) {
				return key.publicKey;
			}
		}
	}
	return undefined;
}

function concatPolicy(body: Uint8Array): Uint8Array {
	const out = new Uint8Array(DST_CODING_POLICY.length + body.length);
	out.set(DST_CODING_POLICY, 0);
	out.set(body, DST_CODING_POLICY.length);
	return out;
}

function unwrap(token: string): Uint8Array | undefined {
	if (
		!token.startsWith(POLICY_PREFIX) ||
		token.length === POLICY_PREFIX.length
	) {
		return undefined;
	}
	return base64UrlDecodeStrict(token.slice(POLICY_PREFIX.length));
}

function isToken(value: string): boolean {
	return /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/.test(value);
}

function range(length: number): number[] {
	return Array.from({ length }, (_item, index) => index);
}
