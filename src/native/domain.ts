/**
 * Native certificate constants.
 * The layout sits beside v1.1 and does not change that wire.
 */

import { utf8 } from "../v1_1/bytes.js";

export const NATIVE_VERSION = 2;
export const CORE_PLUS_SEAL_BUDGET = 192;
export const MAX_CERT_BYTES = 4096;
export const SUBJECT_BYTES = 32;
export const CERT_ID_BYTES = 16;
export const DIGEST_BYTES = 32;
export const KID_BYTES = 32;
export const SEAL_BYTES = 64;
export const SALT_BYTES = 16;
export const COMMITMENT_BYTES = 32;
export const MAX_DERIVED_TIER = 7;
export const MAX_TRUSTED_KEYS = 32;
export const MAX_STACKS = 32;
export const MULTI_STACK_VIEW_DEFAULT = false;

export const ALG_ED25519 = 1;
export const UNDO_REVOKED = 1;
export const UNDO_SUPERSEDED = 2;
export const UNDO_WITHDRAWN = 3;

export const DST_CERT_ID = utf8("agent-cert:native:id\0");
export const DST_ED25519 = utf8("agent-cert:native:ed25519\0");

export type UndoReason = 1 | 2 | 3;
export type ForbiddenKind = "code" | "prompt" | "diff" | "claim";
export type NativeErrorCode = "invalid" | "malformed" | "forbidden" | "budget";

export class NativeError extends Error {
	readonly code: NativeErrorCode;
	readonly kind: ForbiddenKind | "grade" | undefined;

	constructor(
		code: NativeErrorCode,
		message: string,
		kind?: ForbiddenKind | "grade",
	) {
		super(message);
		this.name = "NativeError";
		this.code = code;
		this.kind = kind;
	}
}

export function assertNever(
	value: never,
	message = "unexpected variant",
): never {
	throw new NativeError("invalid", `${message}: ${String(value)}`);
}

const FORBIDDEN_KEYS: Readonly<Record<string, ForbiddenKind>> = {
	code: "code",
	source: "code",
	sources: "code",
	script: "code",
	weight: "code",
	weights: "code",
	prompt: "prompt",
	prompts: "prompt",
	diff: "diff",
	diffs: "diff",
	patch: "diff",
	patches: "diff",
	claim: "claim",
	claims: "claim",
	claimValue: "claim",
	claimValues: "claim",
	claim_value: "claim",
	claim_values: "claim",
	salt: "claim",
	salts: "claim",
	value: "claim",
};

const GRADE_KEYS = new Set(["tier", "grade", "score", "rating"]);

export function forbiddenKey(key: string): ForbiddenKind | undefined {
	return FORBIDDEN_KEYS[key];
}

export function isGradeKey(key: string): boolean {
	return GRADE_KEYS.has(key);
}

export function forbiddenContent(text: string): ForbiddenKind | undefined {
	if (
		text.includes("diff --git") ||
		text.includes("\n+++ ") ||
		text.includes("\n--- a/")
	) {
		return "diff";
	}
	if (
		/^you are\b/i.test(text) ||
		text.toLowerCase().includes("system prompt")
	) {
		return "prompt";
	}
	if (
		text.includes("function ") ||
		text.includes("=>") ||
		text.includes("import ") ||
		text.includes("#include") ||
		text.includes("def ")
	) {
		return "code";
	}
	return undefined;
}
