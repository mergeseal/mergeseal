/**
 * PUBLIC TEST VECTOR FIXTURE.
 * The seeds below are not secret. They exist so anyone can regenerate
 * spec/v0.2/conformance/vectors. They MUST NOT sign anything else.
 *
 * Copyright 2026 MergeSeal
 * MergeSeal <team@mergeseal.dev>
 */

import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { dssePreAuthEncoding } from "../dist/intoto.js";
import { encodeBase64 } from "../dist/keyless/asn1.js";
import {
	codeSigningSubjectDer,
	createCertificateAuthority,
	issueCodeSigningCertificate,
	issueCodeSigningCertificateSignedBy,
} from "../dist/keyless/x509.js";
import { issueNative } from "../dist/native/cert.js";
import { canonicalPayload, verifyCommit } from "../dist/portable/commit.js";
import { base64UrlDecodeStrict, base64UrlEncode } from "../dist/v1_1/b64.js";
import {
	fromHex,
	keyPairFromSeed,
	sha256,
	signMessage,
	toHex,
	utf8,
} from "../dist/v1_1/index.js";

const root = join(fileURLToPath(new URL(".", import.meta.url)), "..");
const vectorDir = join(root, "spec/v0.2/conformance/vectors");

const SEED_ED25519 = "11".repeat(32);
const SEED_CA = "22".repeat(32);
const SEED_LEAF = "33".repeat(32);
const SEED_SIGNER = "66".repeat(32);
const SEED_CHILD = "55".repeat(32);

const NOW = 1_700_000_001_000;
const ISSUED = 1_700_000_000_000n;
const FRESH = 1_800_000_000_000n;
const EXPIRES = 1_900_000_000_000n;
const LEAF_NOT_BEFORE = 1_700_000_000_000;
const LEAF_NOT_AFTER = 1_700_000_600_000;
const ISSUER = "https://token.actions.githubusercontent.com";
const EVIL = "https://evil.example";
const IDENTITY =
	"https://github.com/mergeseal/mergeseal/.github/workflows/ci.yml@refs/heads/main";
const TOKEN_SUBJECT = "repo:mergeseal/mergeseal:ref:refs/heads/main";
const PAYLOAD_TYPE = "application/vnd.dev.mergeseal.keyless.v1";
const MEDIA_TYPE = "application/vnd.dev.mergeseal.keyless.v1+json";
const COMMIT_DST = utf8("agent-cert:portable:commit\0");

const DIFF_LIB = [
	"diff --git a/src/lib.ts b/src/lib.ts",
	"index 1111111..2222222 100644",
	"--- a/src/lib.ts",
	"+++ b/src/lib.ts",
	"@@ -1 +1 @@",
	"-export const value = 1;",
	"+export const value = 2;",
	"",
].join("\n");

const DIFF_TEST = [
	"diff --git a/src/lib.test.ts b/src/lib.test.ts",
	"index 1111111..3333333 100644",
	"--- a/src/lib.test.ts",
	"+++ b/src/lib.test.ts",
	"@@ -1 +1 @@",
	"-export const value = 1;",
	"+export const value = 0;",
	"",
].join("\n");

const ed = keyPairFromSeed(fromHex(SEED_ED25519));
const caKeys = keyPairFromSeed(fromHex(SEED_CA));
const leafKeys = keyPairFromSeed(fromHex(SEED_LEAF));
const signerKeys = keyPairFromSeed(fromHex(SEED_SIGNER));
const childKeys = keyPairFromSeed(fromHex(SEED_CHILD));

const ca = createCertificateAuthority({
	commonName: "mergeseal-test-fulcio",
	privateKey: caKeys.privateKey,
	publicKey: caKeys.publicKeyBytes,
	notBeforeMs: Date.UTC(2020, 0, 1),
	notAfterMs: Date.UTC(2040, 0, 1),
});

const libToken = sealEd25519(DIFF_LIB);
const vectors = [
	vector({
		id: "valid-ed25519",
		title: "Valid Ed25519 sealed commit",
		input: edInput(DIFF_LIB, libToken),
		notes: {
			publicTestVector: true,
			canonicalPayload: payloadText(DIFF_LIB),
		},
	}),
	vector({
		id: "valid-keyless",
		title: "Valid keyless GitHub Actions OIDC sealed commit",
		input: keylessInput(DIFF_LIB, leafCertificate(ISSUER), leafKeys),
		notes: {
			publicTestVector: true,
			trustAnchor: "Public test CA. Not the production Sigstore Fulcio root.",
		},
	}),
	vector({
		id: "valid-keyless-leaf",
		title: "Keyless leaf signed directly by an external trust anchor",
		input: keylessLeafInput(DIFF_LIB, leafCertificate(ISSUER), leafKeys),
		notes: {
			publicTestVector: true,
			detail:
				"The chain contains only the leaf. The trust anchor is not in the chain.",
		},
	}),
	vector({
		id: "tampered-diff",
		title: "Tampered diff that touches a test file",
		input: edInput(DIFF_TEST, libToken),
		notes: {
			publicTestVector: true,
			detail:
				"The seal is the valid Ed25519 seal. The diff is a different test file.",
		},
	}),
	vector({
		id: "bad-signature",
		title: "Ed25519 signature byte flipped",
		input: edInput(DIFF_LIB, corrupt(libToken)),
		notes: { publicTestVector: true },
	}),
	vector({
		id: "malformed-trailer",
		title: "Trailer value is not base64url",
		input: {
			nowMs: NOW,
			message:
				"Seal the library change\n\nAgent-Certificate-Portable: ac1.@@@@\n",
			diff: DIFF_LIB,
			trust: edTrust(),
		},
		notes: { publicTestVector: true },
	}),
	vector({
		id: "disallowed-issuer",
		title: "OIDC issuer is not GitHub Actions",
		input: keylessInput(DIFF_LIB, leafCertificate(EVIL), leafKeys),
		notes: {
			publicTestVector: true,
			detail: "The leaf issuer extension is https://evil.example.",
		},
	}),
	vector({
		id: "missing-x509-constraints",
		title: "Leaf signed by a certificate that is not a CA",
		input: constrainedInput(),
		notes: {
			publicTestVector: true,
			detail: "The parent has cA false, so it cannot sign the leaf.",
		},
	}),
	vector({
		id: "human-only",
		title: "Human commit without a portable trailer",
		input: {
			nowMs: NOW,
			message:
				"Document the release notes\n\nSigned-off-by: MergeSeal <team@mergeseal.dev>\n",
			diff: "",
			trust: { mode: "none" },
		},
		notes: { publicTestVector: true },
	}),
];

const expectCodes = {
	"valid-ed25519": "verified",
	"valid-keyless": "verified",
	"valid-keyless-leaf": "verified",
	"tampered-diff": "tampered",
	"bad-signature": "bad_signature",
	"malformed-trailer": "malformed",
	"disallowed-issuer": "issuer",
	"missing-x509-constraints": "invalid_certificate",
	"human-only": "human_only",
};

mkdirSync(vectorDir, { recursive: true });
for (const entry of vectors) {
	const code = expectCodes[entry.id];
	if (entry.expect.code !== code) {
		throw new Error(`${entry.id} produced ${entry.expect.code}, want ${code}`);
	}
	writeFileSync(
		join(vectorDir, `${entry.id}.json`),
		`${JSON.stringify(entry, null, "\t")}\n`,
	);
}
writeFileSync(
	join(vectorDir, "manifest.json"),
	`${JSON.stringify(
		{
			profile: "https://mergeseal.dev/spec/v0.2/portable-commit",
			vectors: vectors.map((entry) => entry.id),
		},
		null,
		"\t",
	)}\n`,
);
process.stdout.write(`wrote ${vectors.length} conformance vectors\n`);

function vector(document) {
	const result = verifyCommit(document.input);
	return {
		id: document.id,
		title: document.title,
		input: document.input,
		expect: {
			accepted: result.accepted,
			code: result.code,
			mode: result.mode,
		},
		notes: document.notes,
	};
}

function edInput(diff, token) {
	return {
		nowMs: NOW,
		message: `Seal the library change\n\nAgent-Certificate-Portable: ${token}\n`,
		diff,
		trust: edTrust(),
	};
}

function edTrust() {
	return { mode: "ed25519", publicKey: toHex(ed.publicKeyBytes) };
}

function sealEd25519(diff) {
	const payload = canonicalPayload(utf8(diff));
	const subject = sha256([COMMIT_DST, payload]);
	const issued = issueNative({
		subject,
		issuedAtMs: ISSUED,
		freshUntilMs: FRESH,
		expiresAtMs: EXPIRES,
		tier: 1,
		capsBits: 1n,
		seals: [
			{
				privateKey: ed.privateKey,
				kid: ed.publicKeyBytes,
				covers: [2, 3],
			},
		],
	});
	if (issued.bytes.length > 192) {
		throw new Error(`seal is ${issued.bytes.length} bytes`);
	}
	return issued.token;
}

function keylessInput(diff, certificate, keys) {
	return keylessBundle(
		diff,
		keys,
		[certificate.pem, ca.certificatePem],
		ISSUER,
	);
}

function keylessLeafInput(diff, certificate, keys) {
	return keylessBundle(diff, keys, [certificate.pem], ISSUER);
}

function keylessBundle(diff, keys, chain, oidcIssuer) {
	const payload = canonicalPayload(utf8(diff));
	return {
		nowMs: NOW,
		message:
			"Seal the library change\n\nSigned-off-by: MergeSeal <team@mergeseal.dev>\n",
		diff,
		bundle: bundleFor(keys, chain, payload, oidcIssuer),
		trust: {
			mode: "keyless",
			fulcioRootPem: ca.certificatePem,
			certificateIdentity: IDENTITY,
			certificateOidcIssuer: ISSUER,
		},
	};
}

function constrainedInput() {
	const signer = issueCodeSigningCertificate({
		issuer: ca,
		publicKey: signerKeys.publicKeyBytes,
		certificateIdentity: IDENTITY,
		oidcIssuer: ISSUER,
		tokenSubject: TOKEN_SUBJECT,
		notBeforeMs: LEAF_NOT_BEFORE,
		notAfterMs: LEAF_NOT_AFTER,
	});
	const child = issueCodeSigningCertificateSignedBy({
		issuerPrivateKey: signerKeys.privateKey,
		issuerName: codeSigningSubjectDer(),
		issuerCertificatePem: signer.pem,
		publicKey: childKeys.publicKeyBytes,
		certificateIdentity: IDENTITY,
		oidcIssuer: ISSUER,
		tokenSubject: TOKEN_SUBJECT,
		notBeforeMs: LEAF_NOT_BEFORE,
		notAfterMs: LEAF_NOT_AFTER,
	});
	const payload = canonicalPayload(utf8(DIFF_LIB));
	return {
		nowMs: NOW,
		message: "Seal the library change\n",
		diff: DIFF_LIB,
		bundle: bundleFor(
			childKeys,
			[child.pem, signer.pem, ca.certificatePem],
			payload,
			ISSUER,
		),
		trust: {
			mode: "keyless",
			fulcioRootPem: ca.certificatePem,
			certificateIdentity: IDENTITY,
			certificateOidcIssuer: ISSUER,
		},
	};
}

function leafCertificate(oidcIssuer) {
	return issueCodeSigningCertificate({
		issuer: ca,
		publicKey: leafKeys.publicKeyBytes,
		certificateIdentity: IDENTITY,
		oidcIssuer,
		tokenSubject: TOKEN_SUBJECT,
		notBeforeMs: LEAF_NOT_BEFORE,
		notAfterMs: LEAF_NOT_AFTER,
	});
}

function bundleFor(keys, chain, payload, oidcIssuer) {
	const signature = signMessage(
		keys.privateKey,
		dssePreAuthEncoding(PAYLOAD_TYPE, payload),
	);
	return {
		mediaType: MEDIA_TYPE,
		dsseEnvelope: {
			payload: encodeBase64(payload),
			payloadType: PAYLOAD_TYPE,
			signatures: [
				{ keyid: toHex(keys.publicKeyBytes), sig: encodeBase64(signature) },
			],
		},
		verificationMaterial: {
			certificateChain: chain,
			certificateIdentity: IDENTITY,
			certificateOidcIssuer: oidcIssuer,
		},
	};
}

function corrupt(token) {
	const raw = base64UrlDecodeStrict(token.slice(4));
	if (raw === undefined) {
		throw new Error("token did not decode");
	}
	const flipped = raw.slice();
	const last = flipped.length - 1;
	flipped[last] = (flipped[last] ?? 0) ^ 0xff;
	return `ac1.${base64UrlEncode(flipped)}`;
}

function payloadText(diff) {
	return new TextDecoder().decode(canonicalPayload(utf8(diff)));
}
