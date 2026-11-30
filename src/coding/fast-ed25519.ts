/**
 * Node Ed25519 for the CLI. The browser bundle never imports this module.
 * Signatures are RFC 8032, so the pure verifier still accepts them.
 */

import {
	createPrivateKey,
	createPublicKey,
	type KeyObject,
	sign,
	verify,
} from "node:crypto";

import { base64UrlDecodeStrict } from "../v1_1/b64.js";
import { installFastCrypto } from "../v1_1/ed25519.js";
import { CertificateError } from "../v1_1/types.js";

const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const privateKeys = new Map<string, KeyObject>();
const publicKeys = new Map<string, KeyObject>();

export function installNodeCrypto(): void {
	installFastCrypto({
		sign(privateKey: string, message: Uint8Array): Uint8Array {
			return new Uint8Array(sign(null, message, privateKeyOf(privateKey)));
		},
		verify(
			publicKey: Uint8Array,
			message: Uint8Array,
			signature: Uint8Array,
		): boolean {
			try {
				return verify(null, message, publicKeyOf(publicKey), signature);
			} catch {
				return false;
			}
		},
	});
}

function privateKeyOf(encoded: string): KeyObject {
	const cached = privateKeys.get(encoded);
	if (cached !== undefined) {
		return cached;
	}
	const der = base64UrlDecodeStrict(encoded);
	if (der === undefined) {
		throw new CertificateError("invalid_input", "private key is not base64url");
	}
	const key = createPrivateKey({
		key: Buffer.from(der),
		format: "der",
		type: "pkcs8",
	});
	privateKeys.set(encoded, key);
	return key;
}

function publicKeyOf(raw: Uint8Array): KeyObject {
	const id = Buffer.from(raw).toString("hex");
	const cached = publicKeys.get(id);
	if (cached !== undefined) {
		return cached;
	}
	const key = createPublicKey({
		key: Buffer.concat([SPKI_PREFIX, Buffer.from(raw)]),
		format: "der",
		type: "spki",
	});
	publicKeys.set(id, key);
	return key;
}
