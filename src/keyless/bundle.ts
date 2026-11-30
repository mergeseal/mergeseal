/**
 * Keyless seal: an ephemeral Ed25519 key, a Fulcio certificate, and a
 * DSSE envelope over the payload. The private key is not returned.
 * Verification uses the supplied root and does not open a socket.
 *
 * Copyright 2026 MergeSeal
 * MergeSeal <team@mergeseal.dev>
 */

import { dssePreAuthEncoding } from "../intoto.js";
import { bytesEqual, toHex, utf8 } from "../v1_1/bytes.js";
import {
	generateKeyPair,
	keyPairFromSeed,
	signMessage,
	verifyMessage,
} from "../v1_1/ed25519.js";
import { decodeBase64, encodeBase64 } from "./asn1.js";
import { KeylessUsageError, KeylessVerifyError } from "./errors.js";
import { requestFulcioChain } from "./fulcio.js";
import { readGithubActionsToken, requestOidcJwt } from "./oidc.js";
import { chainTrusts, linkedChain, publicKeyPem } from "./x509.js";

export const KEYLESS_MEDIA_TYPE =
	"application/vnd.dev.mergeseal.keyless.v1+json";
export const KEYLESS_PAYLOAD_TYPE = "application/vnd.dev.mergeseal.keyless.v1";

export type KeylessBundle = {
	readonly mediaType: typeof KEYLESS_MEDIA_TYPE;
	readonly dsseEnvelope: {
		readonly payload: string;
		readonly payloadType: typeof KEYLESS_PAYLOAD_TYPE;
		readonly signatures: readonly [
			{ readonly keyid: string; readonly sig: string },
		];
	};
	readonly verificationMaterial: {
		readonly certificateChain: readonly string[];
		readonly certificateIdentity: string;
		readonly certificateOidcIssuer: string;
	};
};

export type SealResult = {
	readonly bundle: KeylessBundle;
	readonly certificateIdentity: string;
	readonly certificateOidcIssuer: string;
};

export async function sealKeyless(input: {
	readonly payload: Uint8Array;
	readonly fulcioUrl: string;
	readonly requestUrl: string;
	readonly requestToken: string;
	readonly audience: string;
	readonly ephemeralSeed?: Uint8Array;
}): Promise<SealResult> {
	const jwt = await requestOidcJwt({
		requestUrl: input.requestUrl,
		requestToken: input.requestToken,
		audience: input.audience,
	});
	const token = readGithubActionsToken(jwt, input.audience);
	const pair =
		input.ephemeralSeed === undefined
			? generateKeyPair()
			: keyPairFromSeed(input.ephemeralSeed);
	const proof = signMessage(pair.privateKey, utf8(token.subject));
	const chain = await requestFulcioChain({
		fulcioUrl: input.fulcioUrl,
		jwt,
		publicKeyPem: publicKeyPem(pair.publicKeyBytes),
		proofOfPossession: proof,
	});
	const linked = linkedChain(chain, undefined);
	if (!bytesEqual(linked.publicKey, pair.publicKeyBytes)) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	if (!linked.names.includes(token.certificateIdentity)) {
		throw new KeylessVerifyError("identity");
	}
	if (linked.issuer !== token.issuer) {
		throw new KeylessVerifyError("issuer");
	}
	const payloadType = KEYLESS_PAYLOAD_TYPE;
	const signature = signMessage(
		pair.privateKey,
		dssePreAuthEncoding(payloadType, input.payload),
	);
	const bundle: KeylessBundle = {
		mediaType: KEYLESS_MEDIA_TYPE,
		dsseEnvelope: {
			payload: encodeBase64(input.payload),
			payloadType,
			signatures: [
				{ keyid: toHex(pair.publicKeyBytes), sig: encodeBase64(signature) },
			],
		},
		verificationMaterial: {
			certificateChain: chain,
			certificateIdentity: token.certificateIdentity,
			certificateOidcIssuer: token.issuer,
		},
	};
	return {
		bundle,
		certificateIdentity: token.certificateIdentity,
		certificateOidcIssuer: token.issuer,
	};
}

export function verifyKeyless(input: {
	readonly bundle: unknown;
	readonly nowMs: number;
	readonly rootPem: string;
	readonly identity: string | undefined;
	readonly identityPattern: string | undefined;
	readonly issuer: string;
}): {
	readonly certificateIdentity: string;
	readonly certificateOidcIssuer: string;
} {
	const material = readBundle(input.bundle);
	const leaf = chainTrusts(material.chain, input.rootPem, input.nowMs);
	const certificateIdentity = matchIdentity(
		leaf.names,
		input.identity,
		input.identityPattern,
	);
	if (leaf.issuer !== input.issuer) {
		throw new KeylessVerifyError("issuer");
	}
	const authenticated = dssePreAuthEncoding(
		material.payloadType,
		material.payload,
	);
	if (
		!verifyMessage(leaf.publicKey, authenticated, material.signature) ||
		(material.keyId.length > 0 && material.keyId !== toHex(leaf.publicKey))
	) {
		throw new KeylessVerifyError("bad_signature");
	}
	return {
		certificateIdentity,
		certificateOidcIssuer: leaf.issuer,
	};
}

function matchIdentity(
	names: readonly string[],
	identity: string | undefined,
	pattern: string | undefined,
): string {
	if ((identity === undefined) === (pattern === undefined)) {
		throw new KeylessUsageError(
			"pass --certificate-identity or --certificate-identity-regexp",
		);
	}
	if (identity !== undefined) {
		if (!names.includes(identity)) {
			throw new KeylessVerifyError("identity");
		}
		return identity;
	}
	if (pattern === undefined || pattern.length < 1 || pattern.length > 256) {
		throw new KeylessUsageError("certificate identity regexp is invalid");
	}
	let expression: RegExp;
	try {
		expression = new RegExp(pattern, "u");
	} catch {
		throw new KeylessUsageError("certificate identity regexp is invalid");
	}
	const found = names.find((name) => fullMatch(expression, name));
	if (found === undefined) {
		throw new KeylessVerifyError("identity");
	}
	return found;
}

function fullMatch(expression: RegExp, name: string): boolean {
	const match = expression.exec(name);
	return match !== null && match.index === 0 && match[0] === name;
}

function readBundle(value: unknown): {
	readonly payload: Uint8Array;
	readonly payloadType: string;
	readonly signature: Uint8Array;
	readonly keyId: string;
	readonly chain: readonly string[];
} {
	if (!isRecord(value) || value.mediaType !== KEYLESS_MEDIA_TYPE) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	if (!isRecord(value.dsseEnvelope) || !isRecord(value.verificationMaterial)) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	const envelope = value.dsseEnvelope;
	const material = value.verificationMaterial;
	if (
		typeof envelope.payload !== "string" ||
		envelope.payloadType !== KEYLESS_PAYLOAD_TYPE ||
		!Array.isArray(envelope.signatures) ||
		envelope.signatures.length !== 1
	) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	const signature = envelope.signatures[0];
	if (
		!isRecord(signature) ||
		typeof signature.sig !== "string" ||
		typeof signature.keyid !== "string"
	) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	const chain = material.certificateChain;
	if (!Array.isArray(chain) || chain.length === 0) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	const pems: string[] = [];
	for (const item of chain) {
		if (typeof item !== "string" || !item.includes("BEGIN CERTIFICATE")) {
			throw new KeylessVerifyError("invalid_certificate");
		}
		pems.push(item);
	}
	const payload = decodeBase64(envelope.payload);
	const rawSig = decodeBase64(signature.sig);
	if (payload === undefined || rawSig === undefined) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	return {
		payload,
		payloadType: envelope.payloadType,
		signature: rawSig,
		keyId: signature.keyid,
		chain: pems,
	};
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}
