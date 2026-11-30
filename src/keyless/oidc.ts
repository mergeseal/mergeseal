/**
 * GitHub Actions OIDC for keyless sealing.
 * The token is requested from ACTIONS_ID_TOKEN_REQUEST_URL.
 * Static MERGESEAL_KEY commands do not call this module.
 *
 * Copyright 2026 MergeSeal
 * MergeSeal <team@mergeseal.dev>
 */

import { base64UrlDecodeStrict } from "../v1_1/b64.js";
import { KeylessUsageError, KeylessVerifyError } from "./errors.js";

export const GITHUB_ACTIONS_ISSUER =
	"https://token.actions.githubusercontent.com";
export const SIGSTORE_AUDIENCE = "sigstore";
export const DEFAULT_FULCIO_URL = "https://fulcio.sigstore.dev";

const WORKFLOW_REF = /^[\w.-]+\/[\w.-]+\/\.github\/workflows\/[\w.-]+@.+$/u;

export type GithubActionsToken = {
	readonly jwt: string;
	readonly issuer: typeof GITHUB_ACTIONS_ISSUER;
	readonly subject: string;
	readonly certificateIdentity: string;
	readonly issuedAtSeconds: number;
};

export async function requestOidcJwt(input: {
	readonly requestUrl: string;
	readonly requestToken: string;
	readonly audience: string;
}): Promise<string> {
	let url: URL;
	try {
		url = new URL(input.requestUrl);
	} catch {
		throw new KeylessUsageError("ACTIONS_ID_TOKEN_REQUEST_URL is not a URL");
	}
	if (url.protocol !== "http:" && url.protocol !== "https:") {
		throw new KeylessUsageError("ACTIONS_ID_TOKEN_REQUEST_URL is not http");
	}
	url.searchParams.set("audience", input.audience);
	let response: Response;
	try {
		response = await fetch(url, {
			method: "GET",
			headers: {
				Accept: "application/json",
				Authorization: `bearer ${input.requestToken}`,
			},
			redirect: "error",
			signal: AbortSignal.timeout(15_000),
		});
	} catch {
		throw new KeylessVerifyError("invalid_certificate");
	}
	if (!response.ok) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	let body: unknown;
	try {
		body = await response.json();
	} catch {
		throw new KeylessVerifyError("invalid_certificate");
	}
	if (
		!isRecord(body) ||
		typeof body.value !== "string" ||
		body.value.length < 1
	) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	return body.value;
}

/**
 * Reads a GitHub Actions token. The signature is Fulcio's job.
 * A token whose issuer is not GitHub Actions is refused here, so
 * this client does not ask Fulcio to bind any other identity.
 */
export function readGithubActionsToken(
	jwt: string,
	audience: string,
): GithubActionsToken {
	const payload = jwtPayload(jwt);
	if (payload.iss !== GITHUB_ACTIONS_ISSUER) {
		throw new KeylessVerifyError("issuer");
	}
	if (!audienceIncludes(payload.aud, audience)) {
		throw new KeylessVerifyError("identity");
	}
	if (typeof payload.sub !== "string" || payload.sub.length < 1) {
		throw new KeylessVerifyError("identity");
	}
	if (
		typeof payload.job_workflow_ref !== "string" ||
		!WORKFLOW_REF.test(payload.job_workflow_ref)
	) {
		throw new KeylessVerifyError("identity");
	}
	if (
		typeof payload.iat !== "number" ||
		!Number.isSafeInteger(payload.iat) ||
		payload.iat < 0
	) {
		throw new KeylessUsageError("oidc iat is not a time");
	}
	if (
		typeof payload.exp !== "number" ||
		!Number.isSafeInteger(payload.exp) ||
		payload.exp <= payload.iat
	) {
		throw new KeylessUsageError("oidc exp is not a time");
	}
	return {
		jwt,
		issuer: GITHUB_ACTIONS_ISSUER,
		subject: payload.sub,
		certificateIdentity: `https://github.com/${payload.job_workflow_ref}`,
		issuedAtSeconds: payload.iat,
	};
}

function jwtPayload(jwt: string): Record<string, unknown> {
	const parts = jwt.split(".");
	if (parts.length !== 3) {
		throw new KeylessUsageError("oidc token is malformed");
	}
	const encoded = parts[1];
	if (encoded === undefined) {
		throw new KeylessUsageError("oidc token is malformed");
	}
	const raw = base64UrlDecodeStrict(encoded);
	if (raw === undefined) {
		throw new KeylessUsageError("oidc token is malformed");
	}
	let parsed: unknown;
	try {
		parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw));
	} catch {
		throw new KeylessUsageError("oidc token is malformed");
	}
	if (!isRecord(parsed)) {
		throw new KeylessUsageError("oidc token is malformed");
	}
	return parsed;
}

function audienceIncludes(aud: unknown, expected: string): boolean {
	if (typeof aud === "string") {
		return aud === expected;
	}
	return Array.isArray(aud) && aud.some((item) => item === expected);
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}
