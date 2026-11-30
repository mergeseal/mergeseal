/**
 * in-toto receipt, DSSE envelope, and the frozen offline trailer.
 *
 * Copyright 2026 MergeSeal
 * MergeSeal <team@mergeseal.dev>
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { describe, it } from "node:test";

import { CORE_PLUS_SEAL_BUDGET, referenceCorePlusSeal } from "mergeseal/native";
import {
	applyAgentCertificate,
	type DsseVerifier,
	dssePreAuthEncoding,
	readAgentCertificate,
	signDsseEnvelope,
	TRAILER_KEY,
	toInTotoStatement,
	type VerifiedReceipt,
	verifyDsseEnvelope,
} from "mergeseal/portable";
import {
	keyPairFromSeed,
	signMessage,
	toHex,
	verifyMessage,
} from "mergeseal/v1.1";

const DIGEST = "1".repeat(64);

describe("in-toto statement", () => {
	it("emits Statement v1 only for a verified receipt", () => {
		const statement = toInTotoStatement({
			verified: true,
			name: "pkg",
			digestSha256: DIGEST,
			tier: 1,
			testCount: 3,
			secretsClean: true,
			humanCosigned: false,
			issuerId: "org",
			keyId: "ed-1",
			timestamp: "1700000000000",
			compactBytes: 128,
			token: "ac1.abc",
		});
		assert.equal(statement._type, "https://in-toto.io/Statement/v1");
		assert.equal(statement.predicateType, "https://mergeseal.dev/receipt/v1");
		assert.equal(
			JSON.stringify(statement),
			`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"pkg","digest":{"sha256":"${DIGEST}"}}],"predicateType":"https://mergeseal.dev/receipt/v1","predicate":{"tier":1,"testCount":3,"secretsClean":true,"humanCosigned":false,"issuerId":"org","keyId":"ed-1","timestamp":"2023-11-14T22:13:20.000Z","compactBytes":128,"token":"ac1.abc"}}`,
		);
		assert.throws(() =>
			toInTotoStatement({
				verified: false,
				name: "pkg",
				digestSha256: DIGEST,
				tier: 1,
				testCount: 3,
				secretsClean: true,
				humanCosigned: false,
				issuerId: "org",
				keyId: "ed-1",
				timestamp: "1700000000000",
				compactBytes: 128,
				token: "ac1.abc",
			} as unknown as VerifiedReceipt),
		);
		assert.throws(() =>
			toInTotoStatement({
				verified: true,
				name: "pkg",
				digestSha256: DIGEST,
				tier: 1,
				testCount: 3,
				secretsClean: true,
				humanCosigned: false,
				issuerId: "org",
				keyId: "ed-1",
				timestamp: "1700000000000",
				compactBytes: 193,
				token: "ac1.abc",
			}),
		);
	});

	it("verifies the compact seal before printing the statement", () => {
		const issued = referenceCorePlusSeal();
		const cli = new URL("../dist/cli.js", import.meta.url);
		const args = [
			cli.pathname,
			"export",
			"--format",
			"in-toto",
			"--token",
			issued.token,
			"--now",
			"1700000000000",
			"--public-key",
			toHex(issued.publicKey),
			"--name",
			"pkg",
			"--issuer-id",
			"org",
			"--test-count",
			"3",
			"--secrets-clean",
			"--human-cosigned",
		];
		const ok = spawnSync(process.execPath, args, { encoding: "utf8" });
		assert.equal(ok.status, 0, ok.stderr);
		const expected = toInTotoStatement({
			verified: true,
			name: "pkg",
			digestSha256: toHex(issued.cert.subject),
			tier: issued.cert.core.tier,
			testCount: 3,
			secretsClean: true,
			humanCosigned: true,
			issuerId: "org",
			keyId: toHex(issued.publicKey),
			timestamp: issued.cert.core.issuedAtMs.toString(),
			compactBytes: issued.bytes.length,
			token: issued.token,
		});
		assert.equal(ok.stdout, `${JSON.stringify(expected)}\n`);
		assert.ok(issued.bytes.length <= 192);

		const badKey = spawnSync(
			process.execPath,
			[
				...args.slice(0, args.indexOf("--public-key") + 1),
				"ab".repeat(32),
				...args.slice(args.indexOf("--public-key") + 2),
				"--json",
			],
			{ encoding: "utf8" },
		);
		assert.equal(badKey.status, 1, badKey.stdout);
		const failure = JSON.parse(badKey.stdout) as {
			ok: boolean;
			exit: number;
			predicateType?: string;
		};
		assert.equal(failure.ok, false);
		assert.equal(failure.exit, 1);
		assert.equal(failure.predicateType, undefined);

		const usage = spawnSync(
			process.execPath,
			[cli.pathname, "export", "--format", "dsse", "--json"],
			{ encoding: "utf8" },
		);
		assert.equal(usage.status, 2);
		const usageBody = JSON.parse(usage.stdout) as {
			exit: number;
			error: string;
		};
		assert.equal(usageBody.exit, 2);
		assert.match(usageBody.error, /in-toto/);
	});

	it("writes the issuance time as RFC 3339", () => {
		const statement = toInTotoStatement(sampleReceipt("1700000000000"));
		assert.equal(statement.predicate.timestamp, "2023-11-14T22:13:20.000Z");
		assert.equal(statement.predicateType, "https://mergeseal.dev/receipt/v1");
		const leap = toInTotoStatement(sampleReceipt("1709164800000"));
		assert.equal(leap.predicate.timestamp, "2024-02-29T00:00:00.000Z");
		const same = toInTotoStatement(sampleReceipt("2023-11-14T22:13:20.000Z"));
		assert.equal(same.predicate.timestamp, "2023-11-14T22:13:20.000Z");
		assert.throws(() =>
			toInTotoStatement(sampleReceipt("2023-11-14T22:13:20Z")),
		);
		assert.throws(() =>
			toInTotoStatement(sampleReceipt("2023-11-14T22:13:20.000+00:00")),
		);
		assert.throws(() => toInTotoStatement(sampleReceipt("01700000000000")));
		assert.throws(() =>
			toInTotoStatement(sampleReceipt("2023-02-31T00:00:00.000Z")),
		);
	});

	it("signs and verifies an opt-in DSSE envelope", () => {
		const pae = new TextDecoder().decode(
			dssePreAuthEncoding(
				"http://example.com/HelloWorld",
				new TextEncoder().encode("hello world"),
			),
		);
		assert.equal(pae, "DSSEv1 29 http://example.com/HelloWorld 11 hello world");
		assert.equal(
			Buffer.from("hello world").toString("base64"),
			"aGVsbG8gd29ybGQ=",
		);

		const statement = toInTotoStatement(sampleReceipt("1700000000000"));
		const signer = keysFrom(9);
		const envelope = signDsseEnvelope(statement, {
			keyId: "ed-1",
			sign(message) {
				return signMessage(signer.privateKey, message);
			},
		});
		assert.equal(envelope.payloadType, "application/vnd.in-toto+json");
		assert.equal(envelope.signatures.length, 1);
		assert.equal(envelope.signatures[0].keyid, "ed-1");
		const payload = JSON.parse(
			Buffer.from(envelope.payload, "base64").toString("utf8"),
		) as { predicateType: string; predicate: { timestamp: string } };
		assert.equal(payload.predicateType, "https://mergeseal.dev/receipt/v1");
		assert.equal(payload.predicate.timestamp, "2023-11-14T22:13:20.000Z");

		const verified = verifyDsseEnvelope(
			envelope,
			verifierFor(signer.publicKeyBytes),
		);
		assert.equal(verified.predicate.timestamp, statement.predicate.timestamp);
		assert.equal(verified.predicateType, statement.predicateType);
		assert.equal(verified.predicate.token, statement.predicate.token);
		assert.equal(JSON.stringify(verified), JSON.stringify(statement));

		const urlSafe = {
			...envelope,
			payload: toUrlSafe(envelope.payload),
			signatures: [
				{
					keyid: envelope.signatures[0].keyid,
					sig: toUrlSafe(envelope.signatures[0].sig),
				},
			],
		} as const;
		assert.equal(
			JSON.stringify(
				verifyDsseEnvelope(urlSafe, verifierFor(signer.publicKeyBytes)),
			),
			JSON.stringify(statement),
		);

		const badSig = `${envelope.signatures[0].sig.startsWith("A") ? "B" : "A"}${envelope.signatures[0].sig.slice(1)}`;
		assert.throws(
			() =>
				verifyDsseEnvelope(
					{
						...envelope,
						signatures: [{ keyid: "ed-1", sig: badSig }],
					},
					verifierFor(signer.publicKeyBytes),
				),
			(error: unknown) =>
				error instanceof Error && error.name === "CertificateError",
		);
		const other = keysFrom(8);
		assert.throws(() =>
			verifyDsseEnvelope(envelope, verifierFor(other.publicKeyBytes)),
		);
		assert.throws(() =>
			verifyDsseEnvelope(
				{ ...envelope, payloadType: "text/plain" },
				verifierFor(signer.publicKeyBytes),
			),
		);
	});

	it("keeps the 192-byte offline trailer byte-for-byte unchanged", () => {
		const issued = referenceCorePlusSeal();
		assert.equal(CORE_PLUS_SEAL_BUDGET, 192);
		assert.equal(issued.bytes.length, 185);
		assert.ok(issued.bytes.length <= 192);
		assert.equal(toHex(issued.bytes), OFFLINE_TRAILER_HEX);
		assert.equal(issued.token, OFFLINE_TRAILER_TOKEN);
		assert.equal(TRAILER_KEY, "Agent-Certificate-Portable");
		const message = applyAgentCertificate("seal the change\n", issued.token);
		assert.equal(
			message,
			`seal the change\n\n${TRAILER_KEY}: ${OFFLINE_TRAILER_TOKEN}\n`,
		);
		assert.equal(readAgentCertificate(message), OFFLINE_TRAILER_TOKEN);
	});
});

const OFFLINE_TRAILER_HEX =
	"a40102025820111111111111111111111111111111111111111111111111111111111111111103a5011b0000018bcfe56800021b000003bb2cc3d800031b000003bb2cc3d801040105010481a40101025820a2fa2f4a355ba2e907a53009e9e37caddf7ac7e66a08ba07631f553072b3f24c03820203045840e65ee6e8a4550766787a2d2a5eb3577cb5213135b44e40a788e1f1f2843985f808ed693c6068e3db22aba2481ab4bc7418bfe51ccf4674dac27f0a500637d607";
const OFFLINE_TRAILER_TOKEN =
	"ac1.pAECAlggEREREREREREREREREREREREREREREREREREREREREREDpQEbAAABi8_laAACGwAAA7ssw9gAAxsAAAO7LMPYAQQBBQEEgaQBAQJYIKL6L0o1W6LpB6UwCenjfK3fesfmagi6B2MfVTBys_JMA4ICAwRYQOZe5uikVQdmeHotKl6zV3y1ITE1tE5Ap4jh8fKEOYX4CO1pPGBo49siq6JIGrS8dBi_5RzPRnTawn8KUAY31gc";

function sampleReceipt(timestamp: string): VerifiedReceipt {
	return {
		verified: true,
		name: "pkg",
		digestSha256: DIGEST,
		tier: 1,
		testCount: 3,
		secretsClean: true,
		humanCosigned: false,
		issuerId: "org",
		keyId: "ed-1",
		timestamp,
		compactBytes: 128,
		token: "ac1.abc",
	};
}

function keysFrom(mark: number): {
	readonly privateKey: string;
	readonly publicKeyBytes: Uint8Array;
} {
	const seed = new Uint8Array(32);
	seed[0] = mark;
	const keys = keyPairFromSeed(seed);
	return { privateKey: keys.privateKey, publicKeyBytes: keys.publicKeyBytes };
}

function verifierFor(publicKey: Uint8Array): DsseVerifier {
	return {
		verify(message, signature) {
			return verifyMessage(publicKey, message, signature);
		},
	};
}

function toUrlSafe(encoded: string): string {
	return encoded.replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
}
