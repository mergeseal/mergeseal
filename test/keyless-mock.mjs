/**
 * Local OIDC token service and Fulcio CA for keyless tests.
 * Started in the CLI process with --import so the request stays on loopback.
 * MERGESEAL_MOCK_PORT selects the port. The server does not hold the process open.
 *
 * Copyright 2026 MergeSeal
 * MergeSeal <team@mergeseal.dev>
 */

import { createHmac } from "node:crypto";
import { createServer } from "node:http";
import {
	certificateWindow,
	createCertificateAuthority,
	GITHUB_ACTIONS_ISSUER,
	issueCodeSigningCertificate,
} from "../dist/keyless/index.js";
import {
	base64UrlEncode,
	fromHex,
	keyPairFromSeed,
	utf8,
	verifyMessage,
} from "../dist/v1_1/index.js";

const SECRET = "oidc-test-secret";
const BEARER = "test-token";
const IAT = 1_700_000_000;
const WORKFLOW = "mergeseal/mergeseal/.github/workflows/ci.yml@refs/heads/main";
const SUBJECT = "repo:mergeseal/mergeseal:ref:refs/heads/main";

const caKeys = keyPairFromSeed(fromHex("22".repeat(32)));
const ca = createCertificateAuthority({
	commonName: "mergeseal-fulcio",
	privateKey: caKeys.privateKey,
	publicKey: caKeys.publicKeyBytes,
	notBeforeMs: Date.UTC(2020, 0, 1),
	notAfterMs: Date.UTC(2040, 0, 1),
});

const goodJwt = signJwt({
	iss: GITHUB_ACTIONS_ISSUER,
	aud: "sigstore",
	sub: SUBJECT,
	iat: IAT,
	exp: IAT + 600,
	job_workflow_ref: WORKFLOW,
});
const badIssuerJwt = signJwt({
	iss: "https://evil.example",
	aud: "sigstore",
	sub: SUBJECT,
	iat: IAT,
	exp: IAT + 600,
	job_workflow_ref: WORKFLOW,
});

const port = process.env.MERGESEAL_MOCK_PORT;
if (port !== undefined && port.length > 0) {
	const server = createServer((req, res) => {
		void route(req, res);
	});
	await new Promise((resolve, reject) => {
		server.once("error", reject);
		server.listen(Number(port), "127.0.0.1", () => resolve(undefined));
	});
	server.unref();
}

function signJwt(claims) {
	const header = base64UrlEncode(
		utf8(JSON.stringify({ alg: "HS256", typ: "JWT" })),
	);
	const body = base64UrlEncode(utf8(JSON.stringify(claims)));
	const mac = createHmac("sha256", SECRET).update(`${header}.${body}`).digest();
	return `${header}.${body}.${base64UrlEncode(new Uint8Array(mac))}`;
}

async function route(req, res) {
	try {
		const url = new URL(req.url ?? "/", "http://127.0.0.1");
		if (
			req.method === "GET" &&
			(url.pathname === "/token" || url.pathname === "/token-bad")
		) {
			if (req.headers.authorization !== `bearer ${BEARER}`) {
				res.writeHead(401).end("unauthorized");
				return;
			}
			if (url.searchParams.get("audience") !== "sigstore") {
				res.writeHead(400).end("audience");
				return;
			}
			const jwt = url.pathname === "/token-bad" ? badIssuerJwt : goodJwt;
			res
				.writeHead(200, { "content-type": "application/json" })
				.end(JSON.stringify({ value: jwt }));
			return;
		}
		if (req.method === "POST" && url.pathname === "/api/v2/signingCert") {
			console.error("fulcio-hit");
			const issued = issueFromRequest(await readBody(req));
			if (issued === undefined) {
				res.writeHead(400).end("rejected");
				return;
			}
			res.writeHead(200, { "content-type": "application/json" }).end(
				JSON.stringify({
					signedCertificateDetachedSct: {
						chain: { certificates: [issued.pem, ca.certificatePem] },
					},
				}),
			);
			return;
		}
		res.writeHead(404).end("missing");
	} catch {
		if (!res.headersSent) {
			res.writeHead(500).end("mock");
		}
	}
}

function issueFromRequest(raw) {
	let body;
	try {
		body = JSON.parse(raw);
	} catch {
		return undefined;
	}
	if (
		!isRecord(body) ||
		!isRecord(body.credentials) ||
		!isRecord(body.publicKeyRequest)
	) {
		return undefined;
	}
	const jwt = body.credentials.oidcIdentityToken;
	const request = body.publicKeyRequest;
	if (
		typeof jwt !== "string" ||
		!isRecord(request) ||
		!isRecord(request.publicKey) ||
		typeof request.publicKey.content !== "string" ||
		typeof request.proofOfPossession !== "string"
	) {
		return undefined;
	}
	const claims = verifyJwt(jwt);
	if (
		claims === undefined ||
		claims.sub !== SUBJECT ||
		typeof claims.job_workflow_ref !== "string" ||
		typeof claims.iss !== "string" ||
		typeof claims.iat !== "number"
	) {
		return undefined;
	}
	const proof = new Uint8Array(
		Buffer.from(request.proofOfPossession, "base64"),
	);
	const publicKey = rawPublicKey(request.publicKey.content);
	if (!verifyMessage(publicKey, utf8(claims.sub), proof)) {
		return undefined;
	}
	const window = certificateWindow(claims.iat);
	return issueCodeSigningCertificate({
		issuer: ca,
		publicKey,
		certificateIdentity: `https://github.com/${claims.job_workflow_ref}`,
		oidcIssuer: claims.iss,
		tokenSubject: claims.sub,
		notBeforeMs: window.notBeforeMs,
		notAfterMs: window.notAfterMs,
	});
}

function verifyJwt(jwt) {
	const parts = jwt.split(".");
	if (parts.length !== 3) {
		return undefined;
	}
	const mac = createHmac("sha256", SECRET)
		.update(`${parts[0]}.${parts[1]}`)
		.digest();
	if (base64UrlEncode(new Uint8Array(mac)) !== parts[2]) {
		return undefined;
	}
	try {
		const parsed = JSON.parse(
			Buffer.from(parts[1], "base64url").toString("utf8"),
		);
		return isRecord(parsed) ? parsed : undefined;
	} catch {
		return undefined;
	}
}

function rawPublicKey(pem) {
	const body = pem
		.replaceAll("-----BEGIN PUBLIC KEY-----", "")
		.replaceAll("-----END PUBLIC KEY-----", "")
		.replaceAll(/\s/gu, "");
	const der = Buffer.from(body, "base64");
	return new Uint8Array(der.subarray(der.length - 32));
}

function readBody(req) {
	return new Promise((resolve, reject) => {
		const chunks = [];
		req.on("data", (chunk) => {
			chunks.push(chunk);
		});
		req.on("end", () => {
			resolve(Buffer.concat(chunks).toString("utf8"));
		});
		req.on("error", reject);
	});
}

function isRecord(value) {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}
