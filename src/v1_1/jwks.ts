/**
 * Trusted issuer keyset, modeled on /.well-known/agent-cert-jwks.json.
 */

import { base64UrlDecodeStrict, base64UrlEncode } from "./b64.js";
import { assertToken } from "./domain.js";
import { inspectPublicKey, PUBLIC_KEY_BYTES } from "./ed25519.js";
import type { IssuerKeyset } from "./types.js";
import { CertificateError } from "./types.js";

export const ISSUER_JWKS_PATH = "/.well-known/agent-cert-jwks.json";

export function parseIssuerJwks(document: unknown): IssuerKeyset {
	if (!isRecord(document)) {
		throw new CertificateError(
			"invalid_input",
			"issuer jwks must be an object",
		);
	}
	const extra = Object.keys(document).filter(
		(key) => key !== "issuer" && key !== "keys",
	);
	if (extra.length > 0 || typeof document.issuer !== "string") {
		throw new CertificateError("invalid_input", "issuer jwks shape is invalid");
	}
	assertToken(document.issuer, "issuer");
	if (!Array.isArray(document.keys) || document.keys.length === 0) {
		throw new CertificateError("invalid_input", "issuer jwks needs keys");
	}
	const keys = [];
	const seen = new Set<string>();
	for (const entry of document.keys) {
		keys.push(readKey(entry, seen));
	}
	return { issuerId: document.issuer, keys };
}

export function formatIssuerJwks(keyset: IssuerKeyset): {
	issuer: string;
	keys: Array<{
		kty: "OKP";
		crv: "Ed25519";
		kid: string;
		use: "sig";
		x: string;
	}>;
} {
	return {
		issuer: keyset.issuerId,
		keys: keyset.keys.map((key) => ({
			kty: "OKP",
			crv: "Ed25519",
			kid: key.kid,
			use: "sig",
			x: base64UrlEncode(key.publicKey),
		})),
	};
}

function readKey(
	entry: unknown,
	seen: Set<string>,
): IssuerKeyset["keys"][number] {
	if (!isRecord(entry)) {
		throw new CertificateError("invalid_input", "issuer jwk must be an object");
	}
	const extra = Object.keys(entry).filter(
		(key) =>
			key !== "kty" &&
			key !== "crv" &&
			key !== "kid" &&
			key !== "x" &&
			key !== "use",
	);
	if (
		extra.length > 0 ||
		entry.kty !== "OKP" ||
		entry.crv !== "Ed25519" ||
		typeof entry.kid !== "string" ||
		typeof entry.x !== "string"
	) {
		throw new CertificateError("invalid_input", "issuer jwk shape is invalid");
	}
	if (entry.use !== undefined && entry.use !== "sig") {
		throw new CertificateError("invalid_input", "issuer jwk use must be sig");
	}
	assertToken(entry.kid, "issuer key id");
	if (seen.has(entry.kid)) {
		throw new CertificateError("invalid_input", "duplicate issuer key id");
	}
	const raw = base64UrlDecodeStrict(entry.x);
	if (raw === undefined || raw.length !== PUBLIC_KEY_BYTES) {
		throw new CertificateError("invalid_input", "issuer jwk x is invalid");
	}
	if (inspectPublicKey(raw) !== undefined) {
		throw new CertificateError(
			"invalid_input",
			"issuer jwk is not a strict Ed25519 key",
		);
	}
	seen.add(entry.kid);
	return { kid: entry.kid, publicKey: raw };
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}
