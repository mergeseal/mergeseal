/**
 * Failures for opt-in GitHub Actions keyless signing.
 * A usage error is exit 2. A verify error is exit 1 and its message
 * is the reason token.
 *
 * Copyright 2026 MergeSeal
 * MergeSeal <team@mergeseal.dev>
 */

export const VERIFY_REASONS = [
	"expired",
	"invalid_certificate",
	"identity",
	"issuer",
	"bad_signature",
] as const;

export type VerifyReason = (typeof VERIFY_REASONS)[number];

export class KeylessUsageError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "KeylessUsageError";
	}
}

export class KeylessVerifyError extends Error {
	readonly reason: VerifyReason;

	constructor(reason: VerifyReason) {
		super(reason);
		this.name = "KeylessVerifyError";
		this.reason = reason;
	}
}
