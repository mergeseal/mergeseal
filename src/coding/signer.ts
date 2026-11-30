/**
 * Out-of-process org signer. `external`, `ci`, and `keychain` share one
 * stdio contract so the org private key is not written beside the coding
 * agent. The command reads the message on stdin and writes 64 signature
 * bytes to stdout. The mode names where that key lives.
 */

import { spawnSync } from "node:child_process";

import { assertNever, CertificateError } from "../v1_1/types.js";

export type SignerMode = "external" | "ci" | "keychain";

export type OrgSigner = {
	readonly mode: SignerMode;
	sign(message: Uint8Array): Uint8Array;
};

const MAX_COMMAND_LENGTH = 4096;

export function commandSigner(command: string, mode: SignerMode): OrgSigner {
	if (
		command.length < 1 ||
		command.length > MAX_COMMAND_LENGTH ||
		command.includes("\0")
	) {
		throw new CertificateError("invalid_input", "signer command is invalid");
	}
	switch (mode) {
		case "external":
		case "ci":
		case "keychain":
			break;
		default:
			throw assertNever(mode);
	}
	return {
		mode,
		sign(message: Uint8Array): Uint8Array {
			const result = spawnSync(command, {
				shell: true,
				input: Buffer.from(message),
				encoding: "buffer",
				timeout: 30_000,
				stdio: ["pipe", "pipe", "pipe"],
			});
			const stdout = result.stdout ?? Buffer.alloc(0);
			if (result.status !== 0 || stdout.length !== 64) {
				throw new CertificateError(
					"invalid_input",
					"org signer did not return a 64-byte signature",
				);
			}
			return new Uint8Array(stdout);
		},
	};
}
