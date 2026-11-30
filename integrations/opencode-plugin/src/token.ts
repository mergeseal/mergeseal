/**
 * Trailer values that are safe to pass to `git interpret-trailers`.
 * `ac1.` is the portable seal, `acp.` a coding policy, `acg.` a coding bundle.
 */

const TOKEN = /^(ac1|acp|acg)\.[A-Za-z0-9_-]+$/u;

/** Base64url payload plus prefix. Larger than a compact seal, small enough to reject a payload. */
export const MAX_TRAILER_TOKEN_LENGTH = 131_072;

export const TRAILER_KEY = "Agent-Certificate-Portable";

export function isSafeTrailerToken(token: string): boolean {
	return token.length <= MAX_TRAILER_TOKEN_LENGTH && TOKEN.test(token);
}
