/**
 * Domain tags for the coding gate. The v1.1 certificate body is unchanged.
 * These tags are separate signed envelopes carried beside an ac1 token.
 */

import { utf8 } from "../v1_1/bytes.js";

export const DST_CODING_POLICY = utf8("agent-cert:v1.1:coding-policy\0");
export const DST_CODING_RECORD = utf8("agent-cert:v1.1:coding-record\0");
export const DST_CODING_COSIGN = utf8("agent-cert:v1.1:coding-cosign\0");

export const CODING_PREFIX = "acg.";
export const TRAILER = "Agent-Certificate";
export const PENDING_NAME = "agent-cert/pending";
export const RAN_NAME = "agent-cert/ran";

export const MAX_GLOBS = 64;
export const MAX_GLOB_LENGTH = 256;
export const MAX_COMMAND_LENGTH = 512;
export const MAX_PATHS = 256;
export const MAX_PATH_LENGTH = 512;
export const MAX_HUMAN_KEYS = 8;
export const MAX_BUNDLE_BYTES = 65_536;
export const EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

export type GateReason =
	| "missing"
	| "stale"
	| "tampered"
	| "out_of_scope"
	| "revoked"
	| "human_required"
	| "record_mismatch"
	| "tests_failed"
	| "test_count"
	| "deps"
	| "test_files"
	| "skipped"
	| "checks"
	| "secret"
	| "retired";

export const CHECKS = [
	"signature",
	"trust",
	"freshness",
	"diff",
	"blast",
	"tests",
	"deps",
	"testfiles",
	"human",
	"revocation",
	"suite",
	"secrets",
] as const;

export type CheckName = (typeof CHECKS)[number];
export type CheckMark = "pass" | "fail";
export type GateChecks = Record<CheckName, CheckMark>;

export function checksOf(mark: CheckMark): GateChecks {
	return {
		signature: mark,
		trust: mark,
		freshness: mark,
		diff: mark,
		blast: mark,
		tests: mark,
		deps: mark,
		testfiles: mark,
		human: mark,
		revocation: mark,
		suite: mark,
		secrets: mark,
	};
}

export function trailerTokens(message: string): string[] {
	const found: string[] = [];
	for (const line of message.split(/\r?\n/)) {
		if (!line.startsWith(`${TRAILER}: `)) {
			continue;
		}
		const token = line.slice(TRAILER.length + 2).trim();
		if (token.length > 0) {
			found.push(token);
		}
	}
	return found;
}

export function trailerToken(message: string): string | undefined {
	const tokens = trailerTokens(message);
	return tokens.length === 0 ? undefined : tokens[tokens.length - 1];
}
