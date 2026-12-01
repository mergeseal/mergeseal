/**
 * Portable commit profile from spec/v0.2.
 * One Ed25519 compact seal or one keyless OIDC bundle, checked offline.
 *
 * Copyright 2026 MergeSeal
 * MergeSeal <team@mergeseal.dev>
 */

import { changedPaths, patchFingerprint } from "../coding/fingerprint.js";
import { testFilesBit } from "../coding/testfiles.js";
import { decodeBase64 } from "../keyless/asn1.js";
import { verifyKeyless as verifyKeylessBundle } from "../keyless/bundle.js";
import { KeylessUsageError, KeylessVerifyError } from "../keyless/errors.js";
import { sealsVerify } from "../native/cert.js";
import { type AsOf, freshnessClock } from "../native/hook.js";
import { base64UrlDecodeStrict } from "../v1_1/b64.js";
import { bytesEqual, fromHex, toHex, utf8 } from "../v1_1/bytes.js";
import { sha256 } from "../v1_1/domain.js";
import { readCompact } from "./compact.js";
import { assertNever, PortableError } from "./domain.js";

const TRAILER_KEY = "Agent-Certificate-Portable";
const COMMIT_DST = utf8("agent-cert:portable:commit\0");

export type VerifyCode =
	| "verified"
	| "human_only"
	| "malformed"
	| "bad_signature"
	| "tampered"
	| "issuer"
	| "invalid_certificate"
	| "identity"
	| "expired"
	| "stale";

export type VerifyMode = "ed25519" | "keyless" | "none";

export type VerifyResult = {
	readonly accepted: boolean;
	readonly code: VerifyCode;
	readonly mode: VerifyMode;
};

export type Trust =
	| { readonly mode: "ed25519"; readonly publicKey: string }
	| {
			readonly mode: "keyless";
			readonly fulcioRootPem: string;
			readonly certificateIdentity: string;
			readonly certificateOidcIssuer: string;
	  }
	| { readonly mode: "none" };

export type CommitInput = {
	readonly nowMs: number;
	readonly asOf?: AsOf;
	readonly message: string;
	readonly diff: string;
	readonly bundle?: unknown;
	readonly trust: Trust;
};

type TrailerRead =
	| { readonly kind: "absent" }
	| { readonly kind: "one"; readonly token: string }
	| { readonly kind: "malformed" };

export function verifyCommit(input: CommitInput): VerifyResult {
	if (!Number.isSafeInteger(input.nowMs) || input.nowMs < 0) {
		return outcome(false, "malformed", "none");
	}
	const trailer = readTrailer(input.message);
	const hasBundle = input.bundle !== undefined && input.bundle !== null;
	if (trailer.kind === "malformed") {
		return outcome(false, "malformed", "ed25519");
	}
	if (trailer.kind === "one" && hasBundle) {
		return outcome(false, "malformed", "none");
	}
	if (trailer.kind === "absent" && !hasBundle) {
		return outcome(false, "human_only", "none");
	}
	if (trailer.kind === "one") {
		return verifyEd25519(input, trailer.token);
	}
	return verifyKeyless(input);
}

export function canonicalPayload(diff: Uint8Array): Uint8Array {
	const fingerprint = toHex(patchFingerprint(diff));
	const paths = changedPaths(diff).sort(byBytes);
	const testFiles = testFilesBit(paths);
	const encoded = paths.map((path) => JSON.stringify(path)).join(",");
	return utf8(
		`{"diffFingerprint":"${fingerprint}","paths":[${encoded}],"testFiles":${testFiles},"v":1}`,
	);
}

function verifyEd25519(input: CommitInput, token: string): VerifyResult {
	switch (input.trust.mode) {
		case "ed25519":
			return verifyEd25519Trust(input, token, input.trust.publicKey);
		case "keyless":
		case "none":
			return outcome(false, "malformed", "ed25519");
		default: {
			const unexpected: never = input.trust;
			return assertNever(unexpected);
		}
	}
}

function verifyEd25519Trust(
	input: CommitInput,
	token: string,
	publicKeyHex: string,
): VerifyResult {
	let compact: ReturnType<typeof readCompact>;
	try {
		compact = readCompact(token);
	} catch (error) {
		if (error instanceof PortableError) {
			return outcome(false, "malformed", "ed25519");
		}
		throw error;
	}
	if (!/^[0-9a-f]{64}$/u.test(publicKeyHex)) {
		return outcome(false, "bad_signature", "ed25519");
	}
	let publicKey: Uint8Array;
	try {
		publicKey = fromHex(publicKeyHex);
	} catch {
		return outcome(false, "bad_signature", "ed25519");
	}
	const keys = new Map([[toHex(publicKey), publicKey]]);
	if (!sealsVerify(compact.cert, keys)) {
		return outcome(false, "bad_signature", "ed25519");
	}
	const now = freshnessClock(
		input.asOf,
		BigInt(input.nowMs),
		compact.cert.core.issuedAtMs,
	);
	if (now >= compact.cert.core.expiresAtMs) {
		return outcome(false, "expired", "ed25519");
	}
	if (now >= compact.cert.core.freshUntilMs) {
		return outcome(false, "stale", "ed25519");
	}
	const subject = commitSubject(utf8(input.diff));
	if (!bytesEqual(compact.cert.subject, subject)) {
		return outcome(false, "tampered", "ed25519");
	}
	return outcome(true, "verified", "ed25519");
}

function verifyKeyless(input: CommitInput): VerifyResult {
	switch (input.trust.mode) {
		case "keyless":
			return verifyKeylessTrust(input, input.trust);
		case "ed25519":
		case "none":
			return outcome(false, "malformed", "keyless");
		default: {
			const unexpected: never = input.trust;
			return assertNever(unexpected);
		}
	}
}

function verifyKeylessTrust(
	input: CommitInput,
	trust: Extract<Trust, { mode: "keyless" }>,
): VerifyResult {
	try {
		verifyKeylessBundle({
			bundle: input.bundle,
			nowMs: input.nowMs,
			rootPem: trust.fulcioRootPem,
			identity: trust.certificateIdentity,
			identityPattern: undefined,
			issuer: trust.certificateOidcIssuer,
		});
	} catch (error) {
		if (error instanceof KeylessVerifyError) {
			return outcome(false, error.reason, "keyless");
		}
		if (error instanceof KeylessUsageError) {
			return outcome(false, "malformed", "keyless");
		}
		throw error;
	}
	const payload = bundlePayload(input.bundle);
	if (payload === undefined) {
		return outcome(false, "invalid_certificate", "keyless");
	}
	if (!bytesEqual(payload, canonicalPayload(utf8(input.diff)))) {
		return outcome(false, "tampered", "keyless");
	}
	return outcome(true, "verified", "keyless");
}

function bundlePayload(bundle: unknown): Uint8Array | undefined {
	if (
		typeof bundle !== "object" ||
		bundle === null ||
		!("dsseEnvelope" in bundle)
	) {
		return undefined;
	}
	const envelope = bundle.dsseEnvelope;
	if (
		typeof envelope !== "object" ||
		envelope === null ||
		!("payload" in envelope) ||
		typeof envelope.payload !== "string"
	) {
		return undefined;
	}
	return decodeBase64(envelope.payload);
}

function commitSubject(diff: Uint8Array): Uint8Array {
	return sha256([COMMIT_DST, canonicalPayload(diff)]);
}

function outcome(
	accepted: boolean,
	code: VerifyCode,
	mode: VerifyMode,
): VerifyResult {
	return { accepted, code, mode };
}

function byBytes(left: string, right: string): number {
	const a = Buffer.from(left, "latin1");
	const b = Buffer.from(right, "latin1");
	const length = Math.min(a.length, b.length);
	for (let index = 0; index < length; index += 1) {
		const diff = (a[index] ?? 0) - (b[index] ?? 0);
		if (diff !== 0) {
			return diff;
		}
	}
	return a.length - b.length;
}

function readTrailer(message: string): TrailerRead {
	const lines = trailerLines(message);
	const values: string[] = [];
	for (const line of lines) {
		const parsed = splitTrailer(line);
		if (parsed?.key !== TRAILER_KEY) {
			continue;
		}
		values.push(parsed.value);
	}
	if (values.length === 0) {
		return { kind: "absent" };
	}
	if (values.length !== 1) {
		return { kind: "malformed" };
	}
	const token = values[0];
	if (token === undefined || !tokenOk(token)) {
		return { kind: "malformed" };
	}
	return { kind: "one", token };
}

function tokenOk(value: string): boolean {
	if (!value.startsWith("ac1.")) {
		return false;
	}
	const payload = value.slice(4);
	return payload.length > 0 && base64UrlDecodeStrict(payload) !== undefined;
}

function trailerLines(message: string): string[] {
	const trimmed = message.replaceAll("\r\n", "\n").replace(/\n+$/u, "");
	if (trimmed.length === 0) {
		return [];
	}
	const lines = trimmed.split("\n");
	let index = lines.length;
	const trailerLines: string[] = [];
	while (index > 0) {
		const line = lines[index - 1] ?? "";
		if (line.length === 0) {
			break;
		}
		if (splitTrailer(line) !== undefined || /^[ \t]/u.test(line)) {
			trailerLines.push(line);
			index -= 1;
			continue;
		}
		break;
	}
	trailerLines.reverse();
	if (!trailerLines.some((line) => splitTrailer(line) !== undefined)) {
		return [];
	}
	return trailerLines;
}

function splitTrailer(
	line: string,
): { readonly key: string; readonly value: string } | undefined {
	let keyEnd = 0;
	while (keyEnd < line.length) {
		const code = line.charCodeAt(keyEnd);
		const alnum =
			(code >= 48 && code <= 57) ||
			(code >= 65 && code <= 90) ||
			(code >= 97 && code <= 122);
		if (alnum || code === 45) {
			keyEnd += 1;
			continue;
		}
		break;
	}
	if (keyEnd === 0 || line.charCodeAt(keyEnd) !== 58) {
		return undefined;
	}
	let valueStart = keyEnd + 1;
	const separator = line.charCodeAt(valueStart);
	if (separator !== 32 && separator !== 9) {
		return undefined;
	}
	while (valueStart < line.length) {
		const code = line.charCodeAt(valueStart);
		if (code !== 32 && code !== 9) {
			break;
		}
		valueStart += 1;
	}
	return { key: line.slice(0, keyEnd), value: line.slice(valueStart) };
}
