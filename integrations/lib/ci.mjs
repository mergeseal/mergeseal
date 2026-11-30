/**
 * Helpers for the GitHub Action and the Bitbucket pipe.
 * An OIDC token is a bearer credential. These commands never write it.
 *
 * Copyright 2026 MergeSeal.
 */

import { createHash } from "node:crypto";
import { chmodSync, readFileSync, writeFileSync } from "node:fs";

function fail(message) {
	process.stderr.write(`mergeseal: ${message}\n`);
	process.exit(2);
}

function readJson(path) {
	try {
		return JSON.parse(readFileSync(path, "utf8"));
	} catch {
		return undefined;
	}
}

function add(left, right) {
	if (!/^\d+$/.test(left) || !/^\d+$/.test(right)) {
		fail("clock values must be millisecond counts");
	}
	const sum = BigInt(left) + BigInt(right);
	if (sum >= 2n ** 64n) {
		fail("clock values must be a u64");
	}
	process.stdout.write(sum.toString());
}

const FIELDS = new Set([
	"ok",
	"summary",
	"error",
	"token",
	"publicKey",
	"badge",
	"reason",
	"exit",
	"agentId",
	"iss",
	"sub",
	"certificateIdentity",
	"certificateOidcIssuer",
]);

function field(path, key) {
	if (!FIELDS.has(key)) {
		fail("unknown result field");
	}
	const body = readJson(path);
	if (body === undefined || body === null || typeof body !== "object") {
		return;
	}
	const value = body[key];
	if (
		typeof value === "string" ||
		typeof value === "number" ||
		typeof value === "boolean"
	) {
		process.stdout.write(String(value));
	}
}

function extractKey(path, destination) {
	const body = readJson(path);
	if (
		body === undefined ||
		body === null ||
		typeof body !== "object" ||
		typeof body.publicKey !== "string" ||
		typeof body.privateKey !== "string" ||
		body.publicKey.length === 0 ||
		body.privateKey.length === 0
	) {
		fail("keygen did not return a key pair");
	}
	writeFileSync(destination, body.privateKey, { mode: 0o600 });
	chmodSync(destination, 0o600);
	process.stdout.write(body.publicKey);
}

function tokenFile(path, destination) {
	const body = readJson(path);
	if (
		body === undefined ||
		body === null ||
		typeof body !== "object" ||
		typeof body.value !== "string" ||
		body.value.length === 0
	) {
		fail("GitHub OIDC response has no token");
	}
	writeFileSync(destination, body.value, { mode: 0o600 });
	chmodSync(destination, 0o600);
}

function oidc(destination) {
	const token = process.env.MERGESEAL_OIDC_TOKEN ?? "";
	const issExact = process.env.MERGESEAL_OIDC_ISS ?? "";
	const issPrefix = process.env.MERGESEAL_OIDC_ISS_PREFIX ?? "";
	const audience = process.env.MERGESEAL_OIDC_AUDIENCE ?? "";
	const repository = process.env.MERGESEAL_OIDC_REPOSITORY ?? "";
	const sha = process.env.MERGESEAL_OIDC_SHA ?? "";
	const parts = token.split(".");
	if (parts.length !== 3 || parts.some((part) => part.length === 0)) {
		fail("OIDC token is malformed");
	}
	let payload;
	try {
		payload = JSON.parse(decodeSegment(parts[1] ?? ""));
	} catch {
		fail("OIDC token payload is not JSON");
	}
	if (
		payload === null ||
		typeof payload !== "object" ||
		Array.isArray(payload)
	) {
		fail("OIDC token payload is not an object");
	}
	const iss = typeof payload.iss === "string" ? payload.iss : "";
	const sub = typeof payload.sub === "string" ? payload.sub : "";
	if (iss.length === 0 || sub.length === 0) {
		fail("OIDC token is missing iss or sub");
	}
	if (iss.length > 512 || sub.length > 4096) {
		fail("OIDC token claims are too long");
	}
	if (/[\r\n\0]/.test(iss) || /[\r\n\0]/.test(sub)) {
		fail("OIDC token claims are not a single line");
	}
	if (issExact.length === 0 && issPrefix.length === 0) {
		fail("OIDC issuer check is unset");
	}
	if (issExact.length > 0 && iss !== issExact) {
		fail("OIDC issuer does not match");
	}
	if (issPrefix.length > 0 && !iss.startsWith(issPrefix)) {
		fail("OIDC issuer does not match");
	}
	if (!audienceOk(payload.aud, audience)) {
		fail(
			audience.length > 0
				? "OIDC audience does not match"
				: "OIDC audience is missing",
		);
	}
	const claimRepo =
		typeof payload.repository === "string" ? payload.repository : "";
	if (repository.length > 0 && claimRepo !== repository) {
		fail("OIDC repository does not match");
	}
	const claimSha = typeof payload.sha === "string" ? payload.sha : "";
	if (sha.length > 0 && claimSha.length > 0 && claimSha !== sha) {
		fail("OIDC sha does not match");
	}
	const agentId = `oidc-${createHash("sha256").update(iss).update("\0").update(sub).digest("hex")}`;
	writeFileSync(
		destination,
		`${JSON.stringify({
			iss,
			sub,
			repository: claimRepo,
			sha: claimSha,
			agentId,
		})}\n`,
		{ mode: 0o600 },
	);
}

function audienceOk(aud, expected) {
	if (expected.length > 0) {
		if (typeof aud === "string") {
			return aud === expected;
		}
		return Array.isArray(aud) && aud.some((item) => item === expected);
	}
	if (typeof aud === "string") {
		return aud.length > 0 && !/[\r\n\0]/.test(aud);
	}
	return (
		Array.isArray(aud) &&
		aud.length > 0 &&
		aud.every((item) => typeof item === "string" && item.length > 0)
	);
}

function decodeSegment(segment) {
	if (!/^[A-Za-z0-9_-]+$/.test(segment)) {
		fail("OIDC token is malformed");
	}
	const pad = "=".repeat((4 - (segment.length % 4)) % 4);
	const bytes = Buffer.from(
		segment.replaceAll("-", "+").replaceAll("_", "/") + pad,
		"base64",
	);
	return bytes.toString("utf8");
}

function writeResult(path) {
	const exitCode = process.env.RESULT_EXIT ?? "0";
	if (!/^\d+$/.test(exitCode)) {
		fail("exit code is not a number");
	}
	const body = {
		ok: process.env.RESULT_OK === "true",
		summary: process.env.RESULT_SUMMARY ?? "",
		token: process.env.RESULT_TOKEN ?? "",
		publicKey: process.env.RESULT_PUBLIC_KEY ?? "",
		oidcSubject: process.env.RESULT_OIDC_SUBJECT ?? "",
		oidcIssuer: process.env.RESULT_OIDC_ISSUER ?? "",
		certificateIdentity: process.env.RESULT_CERT_IDENTITY ?? "",
		certificateOidcIssuer: process.env.RESULT_CERT_ISSUER ?? "",
		bundle: process.env.RESULT_BUNDLE ?? "",
		exitCode: Number(exitCode),
		badge: process.env.RESULT_BADGE ?? "",
		command: process.env.MERGESEAL_COMMAND ?? "",
	};
	writeFileSync(path, `${JSON.stringify(body)}\n`, { mode: 0o600 });
}

const command = process.argv[2] ?? "";

switch (command) {
	case "now":
		process.stdout.write(String(Date.now()));
		break;
	case "add":
		add(process.argv[3] ?? "", process.argv[4] ?? "");
		break;
	case "field":
		field(process.argv[3] ?? "", process.argv[4] ?? "");
		break;
	case "extract-key":
		extractKey(process.argv[3] ?? "", process.argv[4] ?? "");
		break;
	case "token-file":
		tokenFile(process.argv[3] ?? "", process.argv[4] ?? "");
		break;
	case "oidc":
		oidc(process.argv[3] ?? "");
		break;
	case "write-result":
		writeResult(process.argv[3] ?? "");
		break;
	default:
		process.stderr.write("mergeseal: unknown CI helper\n");
		process.exit(2);
}
