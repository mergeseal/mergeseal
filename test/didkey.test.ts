import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { describe, it } from "node:test";
import { parseTrustRoot } from "mergeseal/coding";
import { referenceCorePlusSeal } from "mergeseal/native";
import {
	base64UrlEncode,
	DID_KEY_LENGTH,
	DID_KEY_PREFIX,
	formatDidKey,
	parseDidKey,
	parseEd25519PublicKey,
	readEd25519Key,
} from "mergeseal/v1.1";

const KNOWN_HEX =
	"2e6fcce36701dc791488e0d0b1745cc1e33a4c1c9fcc41c63bd343dbbe0970e6";
const KNOWN_DID = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

const REJECTED = [
	"",
	"did:key:z6Mk",
	"did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK0",
	"did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2do",
	"DID:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
	"did:key:Z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
	"did:key:z6mkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
	"did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2do0",
	"did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doO",
	"did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doI",
	"did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2dol",
	"did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK ",
	" did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
	"did:key:z6LShaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
	KNOWN_HEX,
];

function knownKey(): Uint8Array {
	const key = parseEd25519PublicKey(KNOWN_HEX);
	assert.ok(key);
	return key;
}

describe("did:key", () => {
	it("round-trips the public Ed25519 vector", () => {
		const key = knownKey();
		assert.equal(formatDidKey(key), KNOWN_DID);
		assert.equal(KNOWN_DID.length, DID_KEY_LENGTH);
		assert.equal(KNOWN_DID.startsWith(DID_KEY_PREFIX), true);
		assert.deepEqual(parseDidKey(KNOWN_DID), key);
		assert.deepEqual(parseEd25519PublicKey(KNOWN_DID), key);
		assert.deepEqual(parseEd25519PublicKey(KNOWN_HEX.toUpperCase()), key);
		assert.deepEqual(readEd25519Key(base64UrlEncode(key)), key);
	});

	it("keeps the z6Mk prefix for the extreme keys", () => {
		const zeros = new Uint8Array(32);
		const filled = new Uint8Array(32).fill(0xff);
		const sequence = Uint8Array.from(
			{ length: 32 },
			(_byte, index) => index + 1,
		);
		for (const key of [zeros, filled, sequence]) {
			const text = formatDidKey(key);
			assert.equal(text.length, DID_KEY_LENGTH);
			assert.equal(text.startsWith(DID_KEY_PREFIX), true);
			assert.deepEqual(parseDidKey(text), key);
		}
	});

	it("rejects the same malformed identifiers", () => {
		for (const text of REJECTED) {
			assert.equal(parseDidKey(text), undefined, text);
			if (text.startsWith("did:key:")) {
				assert.equal(readEd25519Key(text), undefined, text);
				assert.equal(parseEd25519PublicKey(text), undefined, text);
			}
		}
		assert.deepEqual(parseEd25519PublicKey(KNOWN_HEX), knownKey());
		assert.equal(parseEd25519PublicKey(base64UrlEncode(knownKey())), undefined);
	});

	it("accepts did:key and hex in a trust root", () => {
		const key = knownKey();
		const fromDid = parseTrustRoot(
			Buffer.from(
				`${JSON.stringify({
					version: 1,
					keys: [
						{
							issuerId: "org",
							keyId: "ed-1",
							publicKey: KNOWN_DID,
							status: "active",
						},
					],
				})}\n`,
			),
		);
		const fromHex = parseTrustRoot(
			Buffer.from(
				`${JSON.stringify({
					version: 1,
					keys: [
						{
							issuerId: "org",
							keyId: "ed-1",
							publicKey: KNOWN_HEX,
							status: "active",
						},
					],
				})}\n`,
			),
		);
		assert.deepEqual(fromDid.keys[0]?.publicKey, key);
		assert.deepEqual(fromHex.keys[0]?.publicKey, key);
		assert.throws(() =>
			parseTrustRoot(
				Buffer.from(
					JSON.stringify({
						version: 1,
						keys: [
							{
								issuerId: "org",
								keyId: "ed-1",
								publicKey: `${KNOWN_DID.slice(0, -1)}0`,
								status: "active",
							},
						],
					}),
				),
			),
		);
	});

	it("verifies a compact seal with did:key and rejects a bad one", () => {
		const issued = referenceCorePlusSeal();
		const did = formatDidKey(issued.publicKey);
		const cli = new URL("../dist/cli.js", import.meta.url);
		const ok = spawnSync(
			process.execPath,
			[
				cli.pathname,
				"portable",
				"verify",
				issued.token,
				"--now",
				"1700000000000",
				"--public-key",
				did,
				"--json",
			],
			{ encoding: "utf8" },
		);
		assert.equal(ok.status, 0, ok.stderr);
		const body = JSON.parse(ok.stdout) as { ok: boolean };
		assert.equal(body.ok, true);
		const bad = spawnSync(
			process.execPath,
			[
				cli.pathname,
				"portable",
				"verify",
				issued.token,
				"--now",
				"1700000000000",
				"--public-key",
				`${did.slice(0, -1)}0`,
				"--json",
			],
			{ encoding: "utf8" },
		);
		assert.equal(bad.status, 2, bad.stdout);
		const failure = JSON.parse(bad.stdout) as {
			ok: boolean;
			exit: number;
			error: string;
		};
		assert.equal(failure.ok, false);
		assert.equal(failure.exit, 2);
		assert.match(failure.error, /32 bytes/);
	});
});
