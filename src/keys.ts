import {
	createPrivateKey,
	createPublicKey,
	generateKeyPairSync,
	type KeyObject,
	sign,
	verify,
} from "node:crypto";

import { CertificateError, type KeyPair } from "./types.js";

const RAW_PUBLIC_BYTES = 32;
const SIGNATURE_BYTES = 64;

export function generateKeyPair(): KeyPair {
	const { privateKey } = generateKeyPairSync("ed25519");
	return {
		publicKey: publicKeyOf(privateKey),
		privateKey: exportPrivateKey(privateKey),
	};
}

export function publicKeyOf(privateKey: KeyObject): string {
	const jwk = createPublicKey(privateKey).export({ format: "jwk" });
	if (typeof jwk.x !== "string") {
		throw new CertificateError(
			"invalid_input",
			"Ed25519 public key export failed",
		);
	}
	return jwk.x;
}

export function exportPrivateKey(privateKey: KeyObject): string {
	const der = privateKey.export({ format: "der", type: "pkcs8" });
	return Buffer.from(der).toString("base64url");
}

export function importPrivateKey(encoded: string): KeyObject {
	const der = decodeUnpadded(encoded);
	if (der === undefined) {
		throw new CertificateError(
			"invalid_input",
			"privateKey is not valid base64url",
		);
	}
	try {
		const key = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
		if (key.asymmetricKeyType !== "ed25519") {
			throw new CertificateError("invalid_input", "privateKey must be Ed25519");
		}
		return key;
	} catch (error) {
		if (error instanceof CertificateError) {
			throw error;
		}
		throw new CertificateError(
			"invalid_input",
			"privateKey is not an Ed25519 PKCS8 key",
		);
	}
}

export function importPublicKey(encoded: string): KeyObject | undefined {
	const raw = decodeUnpadded(encoded);
	if (raw === undefined || raw.length !== RAW_PUBLIC_BYTES) {
		return undefined;
	}
	try {
		const key = createPublicKey({
			key: { kty: "OKP", crv: "Ed25519", x: encoded },
			format: "jwk",
		});
		return key.asymmetricKeyType === "ed25519" ? key : undefined;
	} catch {
		return undefined;
	}
}

export function signBytes(privateKey: KeyObject, message: Uint8Array): string {
	return sign(null, Buffer.from(message), privateKey).toString("base64url");
}

export function signatureMatches(
	publicKey: KeyObject,
	message: Uint8Array,
	signature: string,
): boolean {
	const raw = decodeUnpadded(signature);
	if (raw === undefined || raw.length !== SIGNATURE_BYTES) {
		return false;
	}
	try {
		return verify(null, Buffer.from(message), publicKey, raw);
	} catch {
		return false;
	}
}

function decodeUnpadded(encoded: string): Buffer | undefined {
	if (
		encoded.length === 0 ||
		encoded.includes("=") ||
		!/^[A-Za-z0-9_-]+$/.test(encoded)
	) {
		return undefined;
	}
	const raw = Buffer.from(encoded, "base64url");
	if (raw.length === 0 || raw.toString("base64url") !== encoded) {
		return undefined;
	}
	return raw;
}
