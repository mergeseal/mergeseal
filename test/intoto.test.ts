import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { describe, it } from "node:test";

import { referenceCorePlusSeal } from "mergeseal/native";
import { toInTotoStatement, type VerifiedReceipt } from "mergeseal/portable";
import { toHex } from "mergeseal/v1.1";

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
			`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"pkg","digest":{"sha256":"${DIGEST}"}}],"predicateType":"https://mergeseal.dev/receipt/v1","predicate":{"tier":1,"testCount":3,"secretsClean":true,"humanCosigned":false,"issuerId":"org","keyId":"ed-1","timestamp":"1700000000000","compactBytes":128,"token":"ac1.abc"}}`,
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
});
