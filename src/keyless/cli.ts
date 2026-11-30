/**
 * `keyless seal` and `keyless verify`, and `seal --keyless` / `seal --oidc`.
 * Seal is the only path that requests an OIDC token or calls Fulcio.
 *
 * Copyright 2026 MergeSeal
 * MergeSeal <team@mergeseal.dev>
 */

import { readFileSync, writeFileSync } from "node:fs";

import { EXIT_FAIL, textFailure, withError } from "../cli-contract.js";
import { fromHex } from "../v1_1/bytes.js";
import { sealKeyless, verifyKeyless } from "./bundle.js";
import { KeylessUsageError, KeylessVerifyError } from "./errors.js";

export { KeylessUsageError };

import {
	DEFAULT_FULCIO_URL,
	GITHUB_ACTIONS_ISSUER,
	SIGSTORE_AUDIENCE,
} from "./oidc.js";

type Flags = Map<string, string[]>;

export async function runKeylessCli(
	command: string,
	positionals: readonly string[],
	flags: Flags,
	json: boolean,
): Promise<void> {
	if (command === "seal") {
		if (!flags.has("keyless") && !flags.has("oidc")) {
			throw new KeylessUsageError("seal requires --keyless or --oidc");
		}
		await sealCommand(flags, json);
		return;
	}
	if (command !== "keyless") {
		throw new KeylessUsageError(`unknown command ${command}`);
	}
	const action = positionals[0] ?? "";
	switch (action) {
		case "seal":
			await sealCommand(flags, json);
			return;
		case "verify":
			verifyCommand(flags, json);
			return;
		default:
			throw new KeylessUsageError("keyless requires seal or verify");
	}
}

async function sealCommand(flags: Flags, json: boolean): Promise<void> {
	const payload = readBytes(required(flags, "payload-file"), "payload-file");
	const requestUrl = process.env.ACTIONS_ID_TOKEN_REQUEST_URL;
	const requestToken = process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
	if (
		requestUrl === undefined ||
		requestUrl.length === 0 ||
		requestToken === undefined ||
		requestToken.length === 0
	) {
		throw new KeylessUsageError(
			"ACTIONS_ID_TOKEN_REQUEST_URL and ACTIONS_ID_TOKEN_REQUEST_TOKEN are required",
		);
	}
	const seed = ephemeralSeed(flags);
	const sealed = await sealKeyless({
		payload,
		fulcioUrl: optional(flags, "fulcio-url") ?? DEFAULT_FULCIO_URL,
		requestUrl,
		requestToken,
		audience: optional(flags, "audience") ?? SIGSTORE_AUDIENCE,
		...(seed === undefined ? {} : { ephemeralSeed: seed }),
	});
	const out = optional(flags, "out");
	if (out !== undefined) {
		writeFileSync(out, `${JSON.stringify(sealed.bundle)}\n`);
	}
	const body = {
		ok: true as const,
		keyless: true as const,
		network: true as const,
		certificateIdentity: sealed.certificateIdentity,
		certificateOidcIssuer: sealed.certificateOidcIssuer,
		bundle: sealed.bundle,
		...(out === undefined ? {} : { out }),
	};
	const text =
		out === undefined ? `${JSON.stringify(sealed.bundle)}\n` : `wrote ${out}\n`;
	emit(json, body, text);
}

function verifyCommand(flags: Flags, json: boolean): void {
	const identity = optional(flags, "certificate-identity");
	const identityPattern = optional(flags, "certificate-identity-regexp");
	if ((identity === undefined) === (identityPattern === undefined)) {
		throw new KeylessUsageError(
			"pass --certificate-identity or --certificate-identity-regexp",
		);
	}
	const bundle = readJson(required(flags, "bundle"));
	const rootPem = readText(required(flags, "fulcio-root"), "fulcio-root");
	let verified: {
		readonly certificateIdentity: string;
		readonly certificateOidcIssuer: string;
	};
	try {
		verified = verifyKeyless({
			bundle,
			nowMs: millis(required(flags, "now")),
			rootPem,
			identity,
			identityPattern,
			issuer:
				optional(flags, "certificate-oidc-issuer") ?? GITHUB_ACTIONS_ISSUER,
		});
	} catch (error) {
		if (!(error instanceof KeylessVerifyError)) {
			throw error;
		}
		const body = {
			ok: false as const,
			network: false as const,
			reason: error.reason,
		};
		const text = `reject ${error.reason}\n`;
		emit(json, withError(body, error.reason, EXIT_FAIL, verifyNext()), text);
		if (!json) {
			process.stderr.write(textFailure(error.reason, verifyNext()));
		}
		process.exit(EXIT_FAIL);
	}
	emit(
		json,
		{
			ok: true,
			network: false,
			certificateIdentity: verified.certificateIdentity,
			certificateOidcIssuer: verified.certificateOidcIssuer,
		},
		`ok ${verified.certificateIdentity}\n`,
	);
}

function verifyNext(): string {
	return "npx mergeseal keyless verify --bundle FILE --certificate-identity ID --fulcio-root FILE --now MS --json";
}

function ephemeralSeed(flags: Flags): Uint8Array | undefined {
	const text = optional(flags, "ephemeral-seed");
	if (text === undefined) {
		return undefined;
	}
	if (!/^[0-9a-fA-F]{64}$/u.test(text)) {
		throw new KeylessUsageError("ephemeral-seed must be 32 bytes of hex");
	}
	return fromHex(text.toLowerCase());
}

function millis(text: string): number {
	if (!/^\d+$/u.test(text)) {
		throw new KeylessUsageError("now must be a millisecond timestamp");
	}
	const value = Number(text);
	if (!Number.isSafeInteger(value)) {
		throw new KeylessUsageError("now must be a millisecond timestamp");
	}
	return value;
}

function readBytes(path: string, label: string): Uint8Array {
	try {
		return new Uint8Array(readFileSync(path));
	} catch (error) {
		const message = error instanceof Error ? error.message : "unreadable";
		throw new KeylessUsageError(`cannot read ${label}: ${message}`);
	}
}

function readText(path: string, label: string): string {
	try {
		return readFileSync(path, "utf8");
	} catch (error) {
		const message = error instanceof Error ? error.message : "unreadable";
		throw new KeylessUsageError(`cannot read ${label}: ${message}`);
	}
}

function readJson(path: string): unknown {
	try {
		return JSON.parse(readFileSync(path, "utf8")) as unknown;
	} catch (error) {
		const message = error instanceof Error ? error.message : "unreadable";
		throw new KeylessUsageError(`cannot read bundle: ${message}`);
	}
}

function required(flags: Flags, name: string): string {
	const value = optional(flags, name);
	if (value === undefined || value.length === 0) {
		throw new KeylessUsageError(`missing --${name}`);
	}
	return value;
}

function optional(flags: Flags, name: string): string | undefined {
	const values = flags.get(name);
	return values === undefined ? undefined : values[values.length - 1];
}

function emit(json: boolean, value: unknown, text: string): void {
	if (json) {
		process.stdout.write(`${JSON.stringify(value)}\n`);
		return;
	}
	process.stdout.write(text);
}
