/**
 * Sigstore Fulcio v2 signing-certificate request.
 * The proof of possession is an Ed25519 signature over the OIDC `sub`.
 *
 * Copyright 2026 MergeSeal
 * MergeSeal <team@mergeseal.dev>
 */

import { encodeBase64 } from "./asn1.js";
import { KeylessUsageError, KeylessVerifyError } from "./errors.js";
import { splitCertificates } from "./x509.js";

export async function requestFulcioChain(input: {
	readonly fulcioUrl: string;
	readonly jwt: string;
	readonly publicKeyPem: string;
	readonly proofOfPossession: Uint8Array;
}): Promise<readonly string[]> {
	let endpoint: URL;
	try {
		endpoint = new URL(input.fulcioUrl);
	} catch {
		throw new KeylessUsageError("fulcio url is not a URL");
	}
	if (endpoint.protocol !== "http:" && endpoint.protocol !== "https:") {
		throw new KeylessUsageError("fulcio url is not http");
	}
	const base = endpoint.toString().replace(/\/$/u, "");
	endpoint.href = `${base}/api/v2/signingCert`;
	let response: Response;
	try {
		response = await fetch(endpoint, {
			method: "POST",
			headers: {
				Accept: "application/json",
				"Content-Type": "application/json",
			},
			body: JSON.stringify({
				credentials: { oidcIdentityToken: input.jwt },
				publicKeyRequest: {
					publicKey: {
						algorithm: "ED25519",
						content: input.publicKeyPem,
					},
					proofOfPossession: encodeBase64(input.proofOfPossession),
				},
			}),
			redirect: "error",
			signal: AbortSignal.timeout(15_000),
		});
	} catch {
		throw new KeylessVerifyError("invalid_certificate");
	}
	if (!response.ok) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	const type = response.headers.get("content-type") ?? "";
	if (type.includes("pem")) {
		return chainFromPem(await response.text());
	}
	let body: unknown;
	try {
		body = await response.json();
	} catch {
		throw new KeylessVerifyError("invalid_certificate");
	}
	return chainFromJson(body);
}

function chainFromJson(body: unknown): string[] {
	if (!isRecord(body)) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	const detached = body.signedCertificateDetachedSct;
	const embedded = body.signedCertificateEmbeddedSct;
	const holder = isRecord(detached)
		? detached
		: isRecord(embedded)
			? embedded
			: undefined;
	if (holder === undefined || !isRecord(holder.chain)) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	const certificates = holder.chain.certificates;
	if (!Array.isArray(certificates) || certificates.length === 0) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	const chain: string[] = [];
	for (const item of certificates) {
		if (typeof item !== "string") {
			throw new KeylessVerifyError("invalid_certificate");
		}
		chain.push(...splitCertificates(item));
	}
	if (chain.length === 0) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	return chain;
}

function chainFromPem(text: string): string[] {
	const chain = splitCertificates(text);
	if (chain.length === 0) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	return chain;
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}
