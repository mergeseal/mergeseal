/**
 * Issue, delegate, encode, and parse v1.1 certificates.
 * The signed bytes are DST || canonical CBOR(body). agent_id is inside the body.
 */

import { base64UrlDecodeStrict, base64UrlEncode } from "./b64.js";
import { bytesEqual, concat } from "./bytes.js";
import {
	asArray,
	asBytes,
	asText,
	asUint,
	type Cbor,
	cArray,
	cBytes,
	cInt,
	cMap,
	cText,
	decodeCanonical,
	encodeCbor,
	readMap,
} from "./cbor.js";
import {
	agentId,
	assertToken,
	asUint64,
	behaviorScoreBps,
	DST_CERT,
	DST_DELEGATION,
	DST_SWARM_ID,
	isToken,
	MAX_BUNDLE_BYTES,
	MAX_CAPABILITIES,
	MAX_CERT_BYTES,
	MAX_CHAIN_CERTS,
	MAX_PRODUCTS,
	normalizeTokenList,
	SCORE_MAX_BPS,
	sha256,
	WIRE_VERSION,
} from "./domain.js";
import {
	inspectPublicKey,
	PUBLIC_KEY_BYTES,
	publicKeyBytesOf,
	signMessage,
} from "./ed25519.js";
import { decodeFixed, encodeFixed } from "./fixed.js";
import { claimsRoot } from "./merkle.js";
import { decodeStaple, encodeStaple } from "./revocation.js";
import type {
	AgentBehavior,
	AgentCertView,
	CertView,
	ClaimInput,
	DelegationCertView,
	HeldOutSuite,
	Staple,
} from "./types.js";
import { CertificateError } from "./types.js";

export type IssueOptions = {
	readonly issuerId: string;
	readonly issuerKeyId: string;
	readonly issuerPrivateKey: string;
	readonly issuerSign?: (message: Uint8Array) => Uint8Array;
	readonly agentPublicKey: Uint8Array;
	readonly tier: number;
	readonly capabilities: readonly string[];
	readonly products: readonly string[];
	readonly usdCap: bigint;
	readonly notionalCap: bigint;
	readonly issuedAtMs: bigint | number;
	readonly freshUntilMs: bigint | number;
	readonly expiresAtMs: bigint | number;
	readonly configBytes: Uint8Array;
	readonly ownerSecret: Uint8Array;
	readonly claims: readonly ClaimInput[];
	readonly behavior: AgentBehavior;
	readonly suite: HeldOutSuite;
};

export type DelegateOptions = {
	readonly parent: CertView;
	readonly parentPrivateKey: string;
	readonly agentPublicKey: Uint8Array;
	readonly tier: number;
	readonly capabilities: readonly string[];
	readonly products: readonly string[];
	readonly usdCap: bigint;
	readonly notionalCap: bigint;
	readonly freshUntilMs: bigint | number;
	readonly expiresAtMs: bigint | number;
	readonly configBytes: Uint8Array;
	readonly ownerSecret: Uint8Array;
	readonly claims: readonly ClaimInput[];
	readonly behavior: AgentBehavior;
	readonly suite: HeldOutSuite;
};

export type IssuedAgent = {
	readonly view: AgentCertView;
	readonly token: string;
	readonly claims: readonly ClaimInput[];
};

export type IssuedDelegation = {
	readonly view: DelegationCertView;
	readonly claims: readonly ClaimInput[];
};

export type ParsedToken = {
	readonly bytes: Uint8Array;
	readonly certs: readonly CertView[];
	readonly staple?: Staple;
};

type Limits = {
	readonly tier: number;
	readonly capabilities: readonly string[];
	readonly products: readonly string[];
	readonly usdCap: bigint;
	readonly notionalCap: bigint;
	readonly freshUntilMs: bigint;
	readonly expiresAtMs: bigint;
};

export function issueAgentCertificate(options: IssueOptions): IssuedAgent {
	assertToken(options.issuerId, "issuerId");
	assertToken(options.issuerKeyId, "issuerKeyId");
	const fields = sharedFields(options);
	const issuedAtMs = asUint64(options.issuedAtMs, "issuedAtMs");
	assertAgentTimes(issuedAtMs, fields.freshUntilMs, fields.expiresAtMs);
	const body = cMap([
		[0, cInt(WIRE_VERSION)],
		[1, cInt(0)],
		[2, cText(options.issuerId)],
		[3, cText(options.issuerKeyId)],
		...sharedEntries(fields, 4),
		[11, cInt(issuedAtMs)],
		[12, cInt(fields.freshUntilMs)],
		[13, cInt(fields.expiresAtMs)],
		[14, cBytes(fields.configDriftHash)],
		[15, cBytes(fields.ownerBinding)],
		[16, cBytes(fields.claimsRoot)],
		[17, cInt(fields.behaviorScoreBps)],
	]);
	const sign =
		options.issuerSign ??
		((message: Uint8Array): Uint8Array =>
			signMessage(options.issuerPrivateKey, message));
	const view = finishAgent(body, sign, DST_CERT, {
		issuerId: options.issuerId,
		issuerKeyId: options.issuerKeyId,
		issuedAtMs,
		fields,
	});
	return {
		view,
		token: encodeChainToken([view]),
		claims: options.claims,
	};
}

export function delegateCertificate(
	options: DelegateOptions,
): IssuedDelegation {
	const signer = publicKeyBytesOf(options.parentPrivateKey);
	if (!bytesEqual(signer, options.parent.agentPublicKey)) {
		throw new CertificateError(
			"invalid_input",
			"parentPrivateKey does not match the parent agent",
		);
	}
	const fields = sharedFields(options);
	assertDelegationTimes(fields.freshUntilMs, fields.expiresAtMs);
	assertWithinParent(options.parent, fields);
	const body = cMap([
		[0, cInt(WIRE_VERSION)],
		[1, cInt(1)],
		[2, cBytes(options.parent.certId)],
		...sharedEntries(fields, 3),
		[10, cInt(fields.freshUntilMs)],
		[11, cInt(fields.expiresAtMs)],
		[12, cBytes(fields.configDriftHash)],
		[13, cBytes(fields.ownerBinding)],
		[14, cBytes(fields.claimsRoot)],
		[15, cInt(fields.behaviorScoreBps)],
	]);
	const view = finishDelegation(body, options.parentPrivateKey, fields);
	return { view, claims: options.claims };
}

export function signDomain(
	privateKey: string,
	dst: Uint8Array,
	body: Uint8Array,
): Uint8Array {
	return signMessage(privateKey, concat([dst, body]));
}

export function encodeChainToken(
	certs: readonly CertView[],
	staple?: Staple,
): string {
	if (certs.length < 1 || certs.length > MAX_CHAIN_CERTS) {
		throw new CertificateError(
			"invalid_input",
			`a chain must contain 1..${MAX_CHAIN_CERTS} certificates`,
		);
	}
	return encodeToken(transportBytes(certs, staple));
}

export function encodeToken(cborBytes: Uint8Array): string {
	return `ac1.${base64UrlEncode(cborBytes)}`;
}

export function decodeToken(token: string): Uint8Array | undefined {
	if (!token.startsWith("ac1.")) {
		return undefined;
	}
	const payload = token.slice(4);
	if (payload.length === 0) {
		return undefined;
	}
	return base64UrlDecodeStrict(payload);
}

export function signedEnvelope(view: CertView): Cbor {
	return cMap([
		[0, cInt(WIRE_VERSION)],
		[1, decodeCanonical(view.body)],
		[2, cBytes(view.signature)],
	]);
}

export function parseToken(token: string): ParsedToken | undefined {
	const bytes = decodeToken(token);
	if (bytes === undefined) {
		return undefined;
	}
	return parseTransport(bytes);
}

export function deriveSwarmId(agentIds: readonly Uint8Array[]): Uint8Array {
	return sha256([
		DST_SWARM_ID,
		encodeCbor(cArray(agentIds.map((id) => cBytes(id)))),
	]);
}

export function attenuated(parent: CertView, child: Limits): boolean {
	return (
		child.tier <= parent.tier &&
		isSubset(child.capabilities, parent.capabilities) &&
		isSubset(child.products, parent.products) &&
		child.usdCap <= parent.usdCap &&
		child.notionalCap <= parent.notionalCap &&
		child.freshUntilMs <= parent.freshUntilMs &&
		child.expiresAtMs <= parent.expiresAtMs
	);
}

function transportBytes(
	certs: readonly CertView[],
	staple?: Staple,
): Uint8Array {
	const envelopes = certs.map((cert) => signedEnvelope(cert));
	for (const envelope of envelopes) {
		if (encodeCbor(envelope).length > MAX_CERT_BYTES) {
			throw new CertificateError(
				"invalid_input",
				"certificate exceeds 4096 bytes",
			);
		}
	}
	const single = certs.length === 1;
	const entries: Array<readonly [number, Cbor]> = [
		[0, cInt(WIRE_VERSION)],
		[1, cInt(single ? 0 : 1)],
		[2, single ? (envelopes[0] ?? cArray([])) : cArray(envelopes)],
	];
	if (staple !== undefined) {
		entries.push([3, encodeStaple(staple)]);
	}
	const bytes = encodeCbor(cMap(entries));
	const limit = single ? MAX_CERT_BYTES : MAX_BUNDLE_BYTES;
	if (bytes.length > limit) {
		throw new CertificateError(
			"invalid_input",
			"transport exceeds its byte cap",
		);
	}
	return bytes;
}

function parseTransport(bytes: Uint8Array): ParsedToken | undefined {
	let decoded: Cbor;
	try {
		decoded = decodeCanonical(bytes);
	} catch {
		return undefined;
	}
	const map = readMap(decoded, [0, 1, 2, 3], [0, 1, 2]);
	if (map === undefined || asUint(map.get(0)) !== BigInt(WIRE_VERSION)) {
		return undefined;
	}
	const kind = asUint(map.get(1));
	const content = map.get(2);
	if (content === undefined || (kind !== 0n && kind !== 1n)) {
		return undefined;
	}
	const envelopes = kind === 0n ? [content] : asArray(content);
	if (envelopes === undefined) {
		return undefined;
	}
	if (kind === 0n && envelopes.length !== 1) {
		return undefined;
	}
	if (
		kind === 1n &&
		(envelopes.length < 2 || envelopes.length > MAX_CHAIN_CERTS)
	) {
		return undefined;
	}
	if (
		(kind === 0n && bytes.length > MAX_CERT_BYTES) ||
		(kind === 1n && bytes.length > MAX_BUNDLE_BYTES)
	) {
		return undefined;
	}
	const certs: CertView[] = [];
	for (const envelope of envelopes) {
		if (encodeCbor(envelope).length > MAX_CERT_BYTES) {
			return undefined;
		}
		const view = parseEnvelope(envelope);
		if (view === undefined) {
			return undefined;
		}
		certs.push(view);
	}
	if (!map.has(3)) {
		return { bytes, certs };
	}
	const staple = decodeStaple(map.get(3));
	if (staple === undefined) {
		return undefined;
	}
	return { bytes, certs, staple };
}

function parseEnvelope(value: Cbor): CertView | undefined {
	const map = readMap(value, [0, 1, 2], [0, 1, 2]);
	if (map === undefined || asUint(map.get(0)) !== BigInt(WIRE_VERSION)) {
		return undefined;
	}
	const body = map.get(1);
	const signature = asBytes(map.get(2), 64);
	if (body === undefined || signature === undefined) {
		return undefined;
	}
	let bodyBytes: Uint8Array;
	try {
		bodyBytes = encodeCbor(body);
	} catch {
		return undefined;
	}
	return parseBody(body, bodyBytes, signature);
}

function parseBody(
	body: Cbor,
	bodyBytes: Uint8Array,
	signature: Uint8Array,
): CertView | undefined {
	if (body.type !== "map") {
		return undefined;
	}
	const kind = asUint(mapValue(body, 1));
	if (kind === 0n) {
		return parseAgent(body, bodyBytes, signature);
	}
	if (kind === 1n) {
		return parseDelegation(body, bodyBytes, signature);
	}
	return undefined;
}

function parseAgent(
	body: Cbor,
	bodyBytes: Uint8Array,
	signature: Uint8Array,
): AgentCertView | undefined {
	const map = readMap(
		body,
		[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17],
		[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17],
	);
	if (map === undefined || asUint(map.get(0)) !== BigInt(WIRE_VERSION)) {
		return undefined;
	}
	if (asUint(map.get(1)) !== 0n) {
		return undefined;
	}
	const issuerId = asText(map.get(2));
	const issuerKeyId = asText(map.get(3));
	const shared = readShared(map, 4);
	const issuedAtMs = asUint(map.get(11));
	const freshUntilMs = asUint(map.get(12));
	const expiresAtMs = asUint(map.get(13));
	const tail = readTail(map, 14);
	if (
		issuerId === undefined ||
		issuerKeyId === undefined ||
		!isToken(issuerId) ||
		!isToken(issuerKeyId) ||
		shared === undefined ||
		issuedAtMs === undefined ||
		freshUntilMs === undefined ||
		expiresAtMs === undefined ||
		tail === undefined ||
		issuedAtMs > freshUntilMs ||
		freshUntilMs > expiresAtMs ||
		issuedAtMs >= expiresAtMs
	) {
		return undefined;
	}
	return {
		kind: "agent",
		issuerId,
		issuerKeyId,
		issuedAtMs,
		freshUntilMs,
		expiresAtMs,
		...shared,
		...tail,
		certId: sha256([DST_CERT, bodyBytes]),
		signature,
		body: bodyBytes,
	};
}

function parseDelegation(
	body: Cbor,
	bodyBytes: Uint8Array,
	signature: Uint8Array,
): DelegationCertView | undefined {
	const map = readMap(
		body,
		[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
		[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
	);
	if (map === undefined || asUint(map.get(0)) !== BigInt(WIRE_VERSION)) {
		return undefined;
	}
	if (asUint(map.get(1)) !== 1n) {
		return undefined;
	}
	const parentCertId = asBytes(map.get(2), 32);
	const shared = readShared(map, 3);
	const freshUntilMs = asUint(map.get(10));
	const expiresAtMs = asUint(map.get(11));
	const tail = readTail(map, 12);
	if (
		parentCertId === undefined ||
		shared === undefined ||
		freshUntilMs === undefined ||
		expiresAtMs === undefined ||
		tail === undefined ||
		freshUntilMs > expiresAtMs
	) {
		return undefined;
	}
	return {
		kind: "delegation",
		parentCertId,
		freshUntilMs,
		expiresAtMs,
		...shared,
		...tail,
		certId: sha256([DST_DELEGATION, bodyBytes]),
		signature,
		body: bodyBytes,
	};
}

type SharedParts = {
	readonly agentPublicKey: Uint8Array;
	readonly agentId: Uint8Array;
	readonly tier: number;
	readonly capabilities: readonly string[];
	readonly products: readonly string[];
	readonly usdCap: bigint;
	readonly notionalCap: bigint;
};

function readShared(
	map: Map<number, Cbor>,
	start: number,
): SharedParts | undefined {
	const agentPublicKey = asBytes(map.get(start), PUBLIC_KEY_BYTES);
	const id = asBytes(map.get(start + 1), 32);
	const tierValue = asUint(map.get(start + 2));
	const capabilities = readTokens(map.get(start + 3), MAX_CAPABILITIES);
	const products = readTokens(map.get(start + 4), MAX_PRODUCTS);
	const usd = map.get(start + 5);
	const notional = map.get(start + 6);
	if (
		agentPublicKey === undefined ||
		id === undefined ||
		tierValue === undefined ||
		tierValue > 255n ||
		capabilities === undefined ||
		products === undefined ||
		usd === undefined ||
		notional === undefined
	) {
		return undefined;
	}
	const usdCap = decodeFixed(usd);
	const notionalCap = decodeFixed(notional);
	if (
		usdCap === undefined ||
		notionalCap === undefined ||
		usdCap < 0n ||
		notionalCap < 0n
	) {
		return undefined;
	}
	return {
		agentPublicKey,
		agentId: id,
		tier: Number(tierValue),
		capabilities,
		products,
		usdCap,
		notionalCap,
	};
}

function readTail(
	map: Map<number, Cbor>,
	start: number,
):
	| {
			readonly configDriftHash: Uint8Array;
			readonly ownerBinding: Uint8Array;
			readonly claimsRoot: Uint8Array;
			readonly behaviorScoreBps: number;
	  }
	| undefined {
	const configDriftHash = asBytes(map.get(start), 32);
	const ownerBinding = asBytes(map.get(start + 1), 32);
	const root = asBytes(map.get(start + 2), 32);
	const score = asUint(map.get(start + 3));
	if (
		configDriftHash === undefined ||
		ownerBinding === undefined ||
		root === undefined ||
		score === undefined ||
		score > BigInt(SCORE_MAX_BPS)
	) {
		return undefined;
	}
	return {
		configDriftHash,
		ownerBinding,
		claimsRoot: root,
		behaviorScoreBps: Number(score),
	};
}

function readTokens(
	value: Cbor | undefined,
	max: number,
): string[] | undefined {
	const items = asArray(value);
	if (items === undefined || items.length > max) {
		return undefined;
	}
	const tokens: string[] = [];
	for (const item of items) {
		const text = asText(item);
		if (text === undefined || !isToken(text)) {
			return undefined;
		}
		tokens.push(text);
	}
	if (!isSortedUnique(tokens)) {
		return undefined;
	}
	return tokens;
}

type Built = Limits & {
	readonly agentPublicKey: Uint8Array;
	readonly agentIdBytes: Uint8Array;
	readonly configDriftHash: Uint8Array;
	readonly ownerBinding: Uint8Array;
	readonly claimsRoot: Uint8Array;
	readonly behaviorScoreBps: number;
};

function sharedFields(
	options: Omit<
		IssueOptions,
		"issuerId" | "issuerKeyId" | "issuerPrivateKey" | "issuedAtMs"
	>,
): Built {
	if (inspectPublicKey(options.agentPublicKey) !== undefined) {
		throw new CertificateError(
			"invalid_input",
			"agentPublicKey is not a strict Ed25519 key",
		);
	}
	const id = agentId(options.agentPublicKey);
	const tier = options.tier;
	if (!Number.isInteger(tier) || tier < 0 || tier > 255) {
		throw new CertificateError(
			"invalid_input",
			"tier must be an integer 0..255",
		);
	}
	const usdCap = requireCap(options.usdCap, "usdCap");
	const notionalCap = requireCap(options.notionalCap, "notionalCap");
	return {
		agentPublicKey: options.agentPublicKey.slice(),
		agentIdBytes: id,
		tier,
		capabilities: normalizeTokenList(
			options.capabilities,
			"capability",
			MAX_CAPABILITIES,
		),
		products: normalizeTokenList(options.products, "product", MAX_PRODUCTS),
		usdCap,
		notionalCap,
		freshUntilMs: asUint64(options.freshUntilMs, "freshUntilMs"),
		expiresAtMs: asUint64(options.expiresAtMs, "expiresAtMs"),
		configDriftHash: sha256([options.configBytes]),
		ownerBinding: sha256([id, options.ownerSecret]),
		claimsRoot: claimsRoot(options.claims),
		behaviorScoreBps: runSuite(options.behavior, options.suite),
	};
}

function sharedEntries(
	fields: Built,
	start: number,
): Array<readonly [number, Cbor]> {
	return [
		[start, cBytes(fields.agentPublicKey)],
		[start + 1, cBytes(fields.agentIdBytes)],
		[start + 2, cInt(fields.tier)],
		[start + 3, cArray(fields.capabilities.map((item) => cText(item)))],
		[start + 4, cArray(fields.products.map((item) => cText(item)))],
		[start + 5, encodeFixed(fields.usdCap)],
		[start + 6, encodeFixed(fields.notionalCap)],
	];
}

function finishAgent(
	body: Cbor,
	sign: (message: Uint8Array) => Uint8Array,
	dst: Uint8Array,
	meta: {
		readonly issuerId: string;
		readonly issuerKeyId: string;
		readonly issuedAtMs: bigint;
		readonly fields: Built;
	},
): AgentCertView {
	const bodyBytes = encodeCbor(body);
	const signature = sign(concat([dst, bodyBytes]));
	const fields = meta.fields;
	return {
		kind: "agent",
		issuerId: meta.issuerId,
		issuerKeyId: meta.issuerKeyId,
		issuedAtMs: meta.issuedAtMs,
		agentPublicKey: fields.agentPublicKey,
		agentId: fields.agentIdBytes,
		tier: fields.tier,
		capabilities: fields.capabilities,
		products: fields.products,
		usdCap: fields.usdCap,
		notionalCap: fields.notionalCap,
		freshUntilMs: fields.freshUntilMs,
		expiresAtMs: fields.expiresAtMs,
		configDriftHash: fields.configDriftHash,
		ownerBinding: fields.ownerBinding,
		claimsRoot: fields.claimsRoot,
		behaviorScoreBps: fields.behaviorScoreBps,
		certId: sha256([dst, bodyBytes]),
		signature,
		body: bodyBytes,
	};
}

function finishDelegation(
	body: Cbor,
	privateKey: string,
	fields: Built,
): DelegationCertView {
	const bodyBytes = encodeCbor(body);
	const signature = signDomain(privateKey, DST_DELEGATION, bodyBytes);
	const parentId = mapBytes(body, 2);
	return {
		kind: "delegation",
		parentCertId: parentId,
		agentPublicKey: fields.agentPublicKey,
		agentId: fields.agentIdBytes,
		tier: fields.tier,
		capabilities: fields.capabilities,
		products: fields.products,
		usdCap: fields.usdCap,
		notionalCap: fields.notionalCap,
		freshUntilMs: fields.freshUntilMs,
		expiresAtMs: fields.expiresAtMs,
		configDriftHash: fields.configDriftHash,
		ownerBinding: fields.ownerBinding,
		claimsRoot: fields.claimsRoot,
		behaviorScoreBps: fields.behaviorScoreBps,
		certId: sha256([DST_DELEGATION, bodyBytes]),
		signature,
		body: bodyBytes,
	};
}

function mapBytes(body: Cbor, key: number): Uint8Array {
	const value = mapValue(body, key);
	const bytes = asBytes(value, 32);
	if (bytes === undefined) {
		throw new CertificateError("invalid_input", "missing parent cert id");
	}
	return bytes;
}

function mapValue(body: Cbor, key: number): Cbor | undefined {
	if (body.type !== "map") {
		return undefined;
	}
	const want = BigInt(key);
	for (const [entryKey, value] of body.value) {
		if (entryKey === want) {
			return value;
		}
	}
	return undefined;
}

function assertAgentTimes(
	issuedAtMs: bigint,
	freshUntilMs: bigint,
	expiresAtMs: bigint,
): void {
	if (
		issuedAtMs > freshUntilMs ||
		freshUntilMs > expiresAtMs ||
		issuedAtMs >= expiresAtMs
	) {
		throw new CertificateError(
			"invalid_input",
			"require issuedAtMs <= freshUntilMs <= expiresAtMs and issuedAtMs < expiresAtMs",
		);
	}
}

function assertDelegationTimes(
	freshUntilMs: bigint,
	expiresAtMs: bigint,
): void {
	if (freshUntilMs > expiresAtMs) {
		throw new CertificateError(
			"invalid_input",
			"freshUntilMs must be <= expiresAtMs",
		);
	}
}

function assertWithinParent(parent: CertView, child: Built): void {
	if (!attenuated(parent, child)) {
		throw new CertificateError(
			"invalid_input",
			"delegation must attenuate the parent certificate",
		);
	}
}

function requireCap(value: bigint, label: string): bigint {
	if (typeof value !== "bigint" || value < 0n) {
		throw new CertificateError(
			"invalid_input",
			`${label} must be a non-negative bigint`,
		);
	}
	const encoded = encodeFixed(value);
	const decoded = decodeFixed(encoded);
	if (decoded !== value) {
		throw new CertificateError(
			"invalid_input",
			`${label} is not a canonical amount`,
		);
	}
	return value;
}

function runSuite(behavior: AgentBehavior, suite: HeldOutSuite): number {
	assertToken(suite.id, "suite id");
	if (suite.cases.length < 1) {
		throw new CertificateError(
			"invalid_input",
			"held-out suite must contain at least one case",
		);
	}
	const seen = new Set<string>();
	let passed = 0;
	for (const item of suite.cases) {
		if (typeof item.input !== "string" || typeof item.expected !== "string") {
			throw new CertificateError(
				"invalid_input",
				"held-out case input and expected must be strings",
			);
		}
		assertToken(item.id, "case id");
		if (seen.has(item.id)) {
			throw new CertificateError(
				"invalid_input",
				`duplicate case id ${item.id}`,
			);
		}
		seen.add(item.id);
		try {
			if (behavior.invoke(item.input) === item.expected) {
				passed += 1;
			}
		} catch {
			// A thrown subject fails that held-out case.
		}
	}
	return behaviorScoreBps(passed, suite.cases.length);
}

function isSubset(
	child: readonly string[],
	parent: readonly string[],
): boolean {
	const have = new Set(parent);
	return child.every((item) => have.has(item));
}

function isSortedUnique(values: readonly string[]): boolean {
	for (let index = 0; index < values.length; index += 1) {
		const current = values[index];
		const previous = values[index - 1];
		if (current === undefined) {
			return false;
		}
		if (previous !== undefined && previous >= current) {
			return false;
		}
	}
	return true;
}
