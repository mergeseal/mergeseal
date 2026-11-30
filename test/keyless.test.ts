/**
 * Opt-in keyless CI signing against a local OIDC endpoint and Fulcio CA.
 * The mock runs inside the CLI process. The static trailer stays the golden seal.
 *
 * Copyright 2026 MergeSeal
 * MergeSeal <team@mergeseal.dev>
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { X509Certificate } from "node:crypto";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { before, describe, it } from "node:test";

import {
	chainTrusts,
	codeSigningSubjectDer,
	createCertificateAuthority,
	GITHUB_ACTIONS_ISSUER,
	issueCaCertificate,
	issueCodeSigningCertificate,
	issueCodeSigningCertificateSignedBy,
	KeylessVerifyError,
	verifyKeyless,
} from "mergeseal/keyless";
import { applyAgentCertificate, emitCertificate } from "mergeseal/portable";
import { fromHex, keyPairFromSeed } from "mergeseal/v1.1";

const cli = new URL("../dist/cli.js", import.meta.url);
const mock = new URL("./keyless-mock.mjs", import.meta.url);
const BEARER = "test-token";
const NOW = 1_700_000_001_000;
const EXPIRED = 1_700_000_600_000;
const WORKFLOW = "mergeseal/mergeseal/.github/workflows/ci.yml@refs/heads/main";
const IDENTITY = `https://github.com/${WORKFLOW}`;
const SEED = "33".repeat(32);
const STATIC_SEED = "11".repeat(32);
const GOLDEN =
	"ac1.pAECAlgg839Iv9JanK9aO4oB8O4pDiXyYqsZPUZ3kPHhUoihFUADpQEbAAABi8_laAACGwAAAaMYXFAAAxsAAAG6YNM4AAQBBQEEgaQBAQJYINBKsjJ0K7SrOhNovUYV5ObQIkq3GgFrr4UgozLJd4c3A4ICAwRYQEa-j7A0cRumuTeMmsEzACdYUs6DVrkt0U0c1xmpRhTIzBVTMYlBRNOhYyT2VS3sz5WvnYtQZsGbE2kdvjqryQA";

const caKeys = keyPairFromSeed(fromHex("22".repeat(32)));
const ca = createCertificateAuthority({
	commonName: "mergeseal-fulcio",
	privateKey: caKeys.privateKey,
	publicKey: caKeys.publicKeyBytes,
	notBeforeMs: Date.UTC(2020, 0, 1),
	notAfterMs: Date.UTC(2040, 0, 1),
});

type Run = { status: number | null; stdout: string; stderr: string };

function run(args: string[], env: NodeJS.ProcessEnv, preload: boolean): Run {
	const result = spawnSync(
		process.execPath,
		preload
			? ["--import", mock.pathname, cli.pathname, ...args]
			: [cli.pathname, ...args],
		{
			encoding: "utf8",
			env: { ...process.env, ...env },
			timeout: 15_000,
		},
	);
	return {
		status: result.status,
		stdout: result.stdout,
		stderr: result.stderr,
	};
}

function freePort(): Promise<number> {
	return new Promise((resolve) => {
		const probe = createServer();
		probe.listen(0, "127.0.0.1", () => {
			const address = probe.address();
			const port =
				typeof address === "object" && address !== null ? address.port : 0;
			probe.close(() => resolve(port));
		});
	});
}

describe("keyless oidc", { concurrency: 1 }, () => {
	const dir = mkdtempSync(join(tmpdir(), "mergeseal-keyless-"));
	const payload = join(dir, "payload.json");
	const root = join(dir, "root.pem");
	writeFileSync(payload, '{"kind":"mergeseal-receipt"}\n');
	writeFileSync(root, ca.certificatePem);
	let origin = "";

	before(async () => {
		origin = `http://127.0.0.1:${await freePort()}`;
	});

	it("seals and verifies a keyless bundle, and repeats it", () => {
		const first = seal(["keyless", "seal"]);
		const second = seal(["keyless", "seal"]);
		assert.equal(first.status, 0, first.stderr);
		assert.equal(first.stdout, second.stdout);
		assert.equal(first.stderr.includes("fulcio-hit"), true);
		const oidc = seal(["seal", "--oidc"]);
		assert.equal(oidc.status, 0, oidc.stderr);
		assert.equal(oidc.stdout, first.stdout);
		const body = JSON.parse(first.stdout) as {
			ok: boolean;
			network: boolean;
			keyless: boolean;
			certificateIdentity: string;
			certificateOidcIssuer: string;
			privateKey?: string;
		};
		assert.equal(body.ok, true);
		assert.equal(body.network, true);
		assert.equal(body.keyless, true);
		assert.equal(body.certificateIdentity, IDENTITY);
		assert.equal(body.certificateOidcIssuer, GITHUB_ACTIONS_ISSUER);
		assert.equal(body.privateKey, undefined);
		assert.equal(first.stdout.includes("BEGIN PRIVATE"), false);
		const verified = verify(first.stdout, ["--certificate-identity", IDENTITY]);
		assert.equal(verified.status, 0, verified.stderr);
		const ok = JSON.parse(verified.stdout) as {
			ok: boolean;
			network: boolean;
			certificateIdentity: string;
		};
		assert.equal(ok.ok, true);
		assert.equal(ok.network, false);
		assert.equal(ok.certificateIdentity, IDENTITY);
		assert.equal(verified.stderr.includes("fulcio-hit"), false);
	});

	it("rejects a different certificate identity and a regexp miss", () => {
		const sealed = seal(["keyless", "seal"]);
		assert.equal(sealed.status, 0, sealed.stderr);
		const wrong = verify(sealed.stdout, [
			"--certificate-identity",
			"https://github.com/mergeseal/other/.github/workflows/ci.yml@refs/heads/main",
		]);
		assert.equal(wrong.status, 1);
		assert.equal(jsonError(wrong.stdout), "identity");
		const miss = verify(sealed.stdout, [
			"--certificate-identity-regexp",
			"https://github\\.com/other/.+",
		]);
		assert.equal(miss.status, 1);
		assert.equal(jsonError(miss.stdout), "identity");
		const hit = verify(sealed.stdout, [
			"--certificate-identity-regexp",
			"https://github\\.com/mergeseal/mergeseal/.+",
		]);
		assert.equal(hit.status, 0, hit.stderr);
	});

	it("rejects a different OIDC issuer", () => {
		const sealed = seal(["keyless", "seal"]);
		assert.equal(sealed.status, 0, sealed.stderr);
		const wrong = verify(sealed.stdout, [
			"--certificate-identity",
			IDENTITY,
			"--certificate-oidc-issuer",
			"https://evil.example",
		]);
		assert.equal(wrong.status, 1);
		assert.equal(jsonError(wrong.stdout), "issuer");
	});

	it("rejects an expired certificate and a tampered certificate", () => {
		const sealed = seal(["keyless", "seal"]);
		assert.equal(sealed.status, 0, sealed.stderr);
		const expired = verify(
			sealed.stdout,
			["--certificate-identity", IDENTITY],
			EXPIRED,
		);
		assert.equal(expired.status, 1);
		assert.equal(jsonError(expired.stdout), "expired");
		const invalid = verify(tamperLeaf(sealed.stdout), [
			"--certificate-identity",
			IDENTITY,
		]);
		assert.equal(invalid.status, 1);
		assert.equal(jsonError(invalid.stdout), "invalid_certificate");
	});

	it("does not call Fulcio for a non-GitHub issuer", () => {
		const denied = run(
			[
				"keyless",
				"seal",
				"--payload-file",
				payload,
				"--fulcio-url",
				origin,
				"--ephemeral-seed",
				SEED,
				"--json",
			],
			{
				MERGESEAL_MOCK_PORT: new URL(origin).port,
				ACTIONS_ID_TOKEN_REQUEST_URL: `${origin}/token-bad`,
				ACTIONS_ID_TOKEN_REQUEST_TOKEN: BEARER,
			},
			true,
		);
		assert.equal(denied.status, 1, denied.stderr);
		assert.equal(jsonError(denied.stdout), "issuer");
		assert.equal(denied.stderr.includes("fulcio-hit"), false);
	});

	it("keeps the static key and the 192-byte trailer byte-for-byte", () => {
		const pair = keyPairFromSeed(fromHex(STATIC_SEED));
		const calls: string[] = [];
		const original = globalThis.fetch;
		globalThis.fetch = (() => {
			calls.push("fetch");
			return Promise.reject(new Error("network"));
		}) as typeof fetch;
		try {
			const emitted = emitCertificate(
				"cli",
				"agent-1",
				{
					issuedAtMs: 1_700_000_000_000n,
					freshUntilMs: 1_800_000_000_000n,
					expiresAtMs: 1_900_000_000_000n,
					tier: 1,
					capsBits: 1n,
				},
				pair.privateKey,
			);
			assert.equal(emitted.token, GOLDEN);
			assert.equal(emitted.bytes, 185);
			assert.ok(emitted.bytes <= 192);
			const message = applyAgentCertificate("subject line\n", emitted.token);
			assert.equal(
				message,
				`subject line\n\nAgent-Certificate-Portable: ${GOLDEN}\n`,
			);
			assert.equal(calls.length, 0);
		} finally {
			globalThis.fetch = original;
		}
		const args = [
			"portable",
			"hook",
			"emit",
			"--host",
			"cli",
			"--agent-id",
			"agent-1",
			"--issued-at",
			"1700000000000",
			"--fresh-until",
			"1800000000000",
			"--expires-at",
			"1900000000000",
			"--tier",
			"1",
			"--caps",
			"1",
		];
		const cliRun = run(
			[...args, "--key", pair.privateKey],
			{
				ACTIONS_ID_TOKEN_REQUEST_URL: "http://127.0.0.1:1/token",
				ACTIONS_ID_TOKEN_REQUEST_TOKEN: "nope",
			},
			false,
		);
		assert.equal(cliRun.status, 0, cliRun.stderr);
		assert.equal(cliRun.stdout.trim(), GOLDEN);
		const again = run(args, { MERGESEAL_KEY: pair.privateKey }, false);
		assert.equal(again.status, 0, again.stderr);
		assert.equal(again.stdout.trim(), GOLDEN);
	});

	it("documents keyless on the action and requires id-token write", () => {
		const source = readFileSync(
			new URL("../.github/actions/coding-gate/action.yml", import.meta.url),
			"utf8",
		);
		const guard = source.indexOf('if [ "$GATE_KEYLESS" = "true" ]');
		const command = source.indexOf("keyless seal");
		assert.ok(guard !== -1);
		assert.ok(command > guard);
		assert.equal(source.split("keyless seal").length - 1, 1);
		assert.match(source, /id-token: write/);
		assert.match(source, /keyless:/);
	});

	function seal(prefix: readonly string[]): Run {
		return run(
			[
				...prefix,
				"--payload-file",
				payload,
				"--fulcio-url",
				origin,
				"--ephemeral-seed",
				SEED,
				"--json",
			],
			{
				MERGESEAL_MOCK_PORT: new URL(origin).port,
				ACTIONS_ID_TOKEN_REQUEST_URL: `${origin}/token`,
				ACTIONS_ID_TOKEN_REQUEST_TOKEN: BEARER,
			},
			true,
		);
	}

	function verify(stdout: string, identity: readonly string[], now = NOW): Run {
		const bundle = join(dir, `bundle-${now}-${identity.join("-").length}.json`);
		const parsed = JSON.parse(stdout) as { bundle: unknown };
		writeFileSync(bundle, `${JSON.stringify(parsed.bundle)}\n`);
		return run(
			[
				"keyless",
				"verify",
				"--bundle",
				bundle,
				"--fulcio-root",
				root,
				"--now",
				String(now),
				...identity,
				"--json",
			],
			{
				ACTIONS_ID_TOKEN_REQUEST_URL: "http://127.0.0.1:1/token",
				ACTIONS_ID_TOKEN_REQUEST_TOKEN: "nope",
			},
			false,
		);
	}
});

function jsonError(stdout: string): string {
	const body = JSON.parse(stdout) as { error?: string };
	return body.error ?? "";
}

function tamperLeaf(stdout: string): string {
	const parsed = JSON.parse(stdout) as {
		bundle: { verificationMaterial: { certificateChain: string[] } };
	};
	const leaf = parsed.bundle.verificationMaterial.certificateChain[0] ?? "";
	const body = leaf
		.replaceAll("-----BEGIN CERTIFICATE-----", "")
		.replaceAll("-----END CERTIFICATE-----", "")
		.replaceAll(/\s/gu, "");
	const der = Buffer.from(body, "base64");
	const last = der.length - 1;
	der[last] = (der[last] ?? 0) ^ 0xff;
	const b64 = der.toString("base64");
	const lines: string[] = [];
	for (let index = 0; index < b64.length; index += 64) {
		lines.push(b64.slice(index, index + 64));
	}
	parsed.bundle.verificationMaterial.certificateChain[0] = `-----BEGIN CERTIFICATE-----\n${lines.join("\n")}\n-----END CERTIFICATE-----\n`;
	return JSON.stringify(parsed);
}

describe("keyless certificate constraints", () => {
	const notBeforeMs = Date.UTC(2020, 0, 1);
	const notAfterMs = Date.UTC(2040, 0, 1);
	const leafNotBefore = 1_700_000_000_000;
	const leafNotAfter = 1_700_000_600_000;
	const nowMs = 1_700_000_001_000;
	const caKeys = keyPairFromSeed(fromHex("77".repeat(32)));
	const ca = createCertificateAuthority({
		commonName: "mergeseal-fulcio",
		privateKey: caKeys.privateKey,
		publicKey: caKeys.publicKeyBytes,
		notBeforeMs,
		notAfterMs,
	});
	const leafKeys = keyPairFromSeed(fromHex("44".repeat(32)));
	const leaf = issueCodeSigningCertificate({
		issuer: ca,
		publicKey: leafKeys.publicKeyBytes,
		certificateIdentity: IDENTITY,
		oidcIssuer: GITHUB_ACTIONS_ISSUER,
		tokenSubject: "repo:mergeseal/mergeseal:ref:refs/heads/main",
		notBeforeMs: leafNotBefore,
		notAfterMs: leafNotAfter,
	});

	it("rejects a forged child signed by a non-CA Fulcio leaf", () => {
		const forgedIdentity =
			"https://github.com/evil/evil/.github/workflows/ci.yml@refs/heads/main";
		const forgedIssuer = "https://evil.example";
		const childKeys = keyPairFromSeed(fromHex("55".repeat(32)));
		const forged = issueCodeSigningCertificateSignedBy({
			issuerPrivateKey: leafKeys.privateKey,
			issuerName: codeSigningSubjectDer(),
			issuerCertificatePem: leaf.pem,
			publicKey: childKeys.publicKeyBytes,
			certificateIdentity: forgedIdentity,
			oidcIssuer: forgedIssuer,
			tokenSubject: "repo:evil/evil:ref:refs/heads/main",
			notBeforeMs: leafNotBefore,
			notAfterMs: leafNotAfter,
		});
		const forgedCert = new X509Certificate(forged.pem);
		const leafCert = new X509Certificate(leaf.pem);
		assert.equal(forgedCert.verify(leafCert.publicKey), true);
		assert.notEqual(forgedCert.subjectAltName, leafCert.subjectAltName);
		assert.throws(
			() => rejectForged(forged.pem, leaf.pem, forgedIdentity, forgedIssuer),
			(error: unknown) =>
				error instanceof KeylessVerifyError &&
				error.reason === "invalid_certificate",
		);
		const signerKeys = keyPairFromSeed(fromHex("56".repeat(32)));
		const signer = issueCodeSigningCertificateSignedBy({
			issuerPrivateKey: ca.privateKey,
			issuerName: ca.subjectDer,
			issuerCertificatePem: ca.certificatePem,
			publicKey: signerKeys.publicKeyBytes,
			certificateIdentity: IDENTITY,
			oidcIssuer: GITHUB_ACTIONS_ISSUER,
			tokenSubject: "repo:mergeseal/mergeseal:ref:refs/heads/main",
			notBeforeMs: leafNotBefore,
			notAfterMs: leafNotAfter,
			keyCertSign: true,
		});
		const marked = issueCodeSigningCertificateSignedBy({
			issuerPrivateKey: signerKeys.privateKey,
			issuerName: codeSigningSubjectDer(),
			issuerCertificatePem: signer.pem,
			publicKey: childKeys.publicKeyBytes,
			certificateIdentity: forgedIdentity,
			oidcIssuer: forgedIssuer,
			tokenSubject: "repo:evil/evil:ref:refs/heads/main",
			notBeforeMs: leafNotBefore,
			notAfterMs: leafNotAfter,
		});
		const markedCert = new X509Certificate(marked.pem);
		const signerCert = new X509Certificate(signer.pem);
		assert.equal(markedCert.verify(signerCert.publicKey), true);
		assert.equal(markedCert.checkIssued(signerCert), true);
		assert.throws(
			() => rejectForged(marked.pem, signer.pem, forgedIdentity, forgedIssuer),
			(error: unknown) =>
				error instanceof KeylessVerifyError &&
				error.reason === "invalid_certificate",
		);
	});

	function rejectForged(
		childPem: string,
		signerPem: string,
		forgedIdentity: string,
		forgedIssuer: string,
	): void {
		verifyKeyless({
			bundle: {
				mediaType: "application/vnd.dev.mergeseal.keyless.v1+json",
				dsseEnvelope: {
					payload: Buffer.from("forged").toString("base64"),
					payloadType: "application/vnd.dev.mergeseal.keyless.v1",
					signatures: [
						{ keyid: "00", sig: Buffer.alloc(64).toString("base64") },
					],
				},
				verificationMaterial: {
					certificateChain: [childPem, signerPem, ca.certificatePem],
					certificateIdentity: forgedIdentity,
					certificateOidcIssuer: forgedIssuer,
				},
			},
			nowMs,
			rootPem: ca.certificatePem,
			identity: forgedIdentity,
			identityPattern: undefined,
			issuer: forgedIssuer,
		});
	}

	it("accepts a leaf signed directly by an external trust anchor", () => {
		const trusted = chainTrusts([leaf.pem], ca.certificatePem, nowMs);
		assert.equal(trusted.names[0], IDENTITY);
		assert.equal(trusted.issuer, GITHUB_ACTIONS_ISSUER);
	});

	it("rejects a CA leaf and a path that exceeds pathLenConstraint", () => {
		assert.throws(
			() => chainTrusts([ca.certificatePem], ca.certificatePem, nowMs),
			(error: unknown) =>
				error instanceof KeylessVerifyError &&
				error.reason === "invalid_certificate",
		);
		const rootKeys = keyPairFromSeed(fromHex("88".repeat(32)));
		const root = createCertificateAuthority({
			commonName: "limited-root",
			privateKey: rootKeys.privateKey,
			publicKey: rootKeys.publicKeyBytes,
			notBeforeMs,
			notAfterMs,
			pathLenConstraint: 0,
		});
		const directKeys = keyPairFromSeed(fromHex("45".repeat(32)));
		const direct = issueCodeSigningCertificate({
			issuer: root,
			publicKey: directKeys.publicKeyBytes,
			certificateIdentity: IDENTITY,
			oidcIssuer: GITHUB_ACTIONS_ISSUER,
			tokenSubject: "repo:mergeseal/mergeseal:ref:refs/heads/main",
			notBeforeMs: leafNotBefore,
			notAfterMs: leafNotAfter,
		});
		const trusted = chainTrusts(
			[direct.pem, root.certificatePem],
			root.certificatePem,
			nowMs,
		);
		assert.equal(trusted.names[0], IDENTITY);
		const midKeys = keyPairFromSeed(fromHex("66".repeat(32)));
		const mid = issueCaCertificate({
			issuer: root,
			commonName: "intermediate",
			privateKey: midKeys.privateKey,
			publicKey: midKeys.publicKeyBytes,
			notBeforeMs,
			notAfterMs,
		});
		const nested = issueCodeSigningCertificate({
			issuer: mid,
			publicKey: leafKeys.publicKeyBytes,
			certificateIdentity: IDENTITY,
			oidcIssuer: GITHUB_ACTIONS_ISSUER,
			tokenSubject: "repo:mergeseal/mergeseal:ref:refs/heads/main",
			notBeforeMs: leafNotBefore,
			notAfterMs: leafNotAfter,
		});
		assert.throws(
			() =>
				chainTrusts(
					[nested.pem, mid.certificatePem, root.certificatePem],
					root.certificatePem,
					nowMs,
				),
			(error: unknown) =>
				error instanceof KeylessVerifyError &&
				error.reason === "invalid_certificate",
		);
	});
});
