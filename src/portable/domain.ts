/**
 * Portable certificate constants. The wire stays the native core plus one seal.
 */

import type { ForbiddenKind } from "../native/domain.js";

/** Distinct from the coding gate's `Agent-Certificate` bundle trailer. */
export const TRAILER_KEY = "Agent-Certificate-Portable";
export const CERTIFICATE_HEADER = "x-agent-certificate";
export const RECEIPT_KIND = "agent-cert-receipt";
export const RECEIPT_VERSION = 1;

export type AgentHost = "cursor" | "claude-code" | "codex" | "windsurf" | "cli";

export type PortableCode = "invalid" | "forbidden" | "budget" | "usage";

export class PortableError extends Error {
	readonly code: PortableCode;
	readonly kind: ForbiddenKind | undefined;

	constructor(code: PortableCode, message: string, kind?: ForbiddenKind) {
		super(message);
		this.name = "PortableError";
		this.code = code;
		this.kind = kind;
	}
}

export class PortableUsageError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "PortableUsageError";
	}
}

export function assertNever(
	value: never,
	message = "unexpected variant",
): never {
	throw new PortableError("invalid", `${message}: ${String(value)}`);
}
