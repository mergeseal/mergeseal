/**
 * Coding certificate bundle. A v1.1 ac1 token plus a signed record that
 * binds the exact diff, tree, and passing test command.
 */

import { base64UrlDecodeStrict, base64UrlEncode } from "../v1_1/b64.js";
import { bytesEqual } from "../v1_1/bytes.js";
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
} from "../v1_1/cbor.js";
import {
	encodeToken,
	issueAgentCertificate,
	parseToken,
	signDomain,
} from "../v1_1/cert.js";
import { assertToken, sha256 } from "../v1_1/domain.js";
import { publicKeyBytesOf } from "../v1_1/ed25519.js";
import {
	decodeClaimProof,
	encodeClaimProof,
	proveClaim,
} from "../v1_1/merkle.js";
import type { ClaimCheck, ClaimInput, ClaimValue } from "../v1_1/types.js";
import { CertificateError } from "../v1_1/types.js";
import {
	type CheckCommands,
	evidenceDigest,
	SUITE_MAX,
	suiteOk,
} from "./checks.js";
import { dependencyBit } from "./deps.js";
import {
	CODING_PREFIX,
	DST_CODING_COSIGN,
	DST_CODING_RECORD,
	MAX_BUNDLE_BYTES,
	MAX_GLOB_LENGTH,
	MAX_PATH_LENGTH,
	MAX_PATHS,
	trailerTokens,
} from "./domain.js";
import type { WorkView } from "./git.js";
import type { SignedPolicy } from "./policy.js";
import { secretBit } from "./secrets.js";
import type { OrgSigner } from "./signer.js";
import { testFilesBit } from "./testfiles.js";

const MAX_TEST_COUNT = 0xffffffff;

const OWNER = sha256([
	new TextEncoder().encode("agent-cert:v1.1:coding-owner"),
]);

export type CodingRecord = {
	readonly policyId: string;
	readonly policyDigest: Uint8Array;
	readonly certId: Uint8Array;
	readonly diffDigest: Uint8Array;
	readonly treeDigest: Uint8Array;
	readonly testCommand: string;
	readonly testedAtMs: bigint;
	readonly exitCode: number;
	readonly files: readonly string[];
	readonly linesChanged: number;
	readonly insertions: number;
	readonly deletions: number;
	readonly testCount: number;
	readonly deps: 0 | 1;
	readonly testFiles: 0 | 1;
	readonly packagePattern: string;
	readonly fingerprint: Uint8Array;
	readonly suite: number;
	readonly evidence: Uint8Array;
	readonly secret: 0 | 1;
	readonly agent: 0 | 1;
	readonly signer: string;
};

export type ParsedCosign = {
	readonly body: Uint8Array;
	readonly signature: Uint8Array;
	readonly recordDigest: Uint8Array;
	readonly signerId: string;
	readonly signedAtMs: bigint;
};

export type ParsedBundle = {
	readonly record: CodingRecord;
	readonly recordBody: Uint8Array;
	readonly recordSignature: Uint8Array;
	readonly policyToken: string;
	readonly certificate: string;
	readonly claims: readonly ClaimCheck[];
	readonly cosign?: ParsedCosign;
};

export type SealInput = {
	readonly policy: SignedPolicy;
	readonly work: WorkView;
	readonly issuerPrivateKey: string;
	readonly issuerSigner?: OrgSigner;
	readonly agentPrivateKey: string;
	readonly testedAtMs: bigint;
	readonly exitCode: number;
	readonly humanPrivateKey?: string;
	readonly humanId?: string;
	readonly testCount?: number;
	readonly checks: CheckCommands & { readonly suite: number };
	readonly agentTouched?: boolean;
	readonly packagePattern?: string;
};

export function sealBundle(input: SealInput): string {
	if (input.exitCode !== 0) {
		throw new CertificateError(
			"invalid_input",
			"a coding certificate requires a passing test command",
		);
	}
	const lines = input.work.insertions + input.work.deletions;
	if (!Number.isSafeInteger(lines)) {
		throw new CertificateError("invalid_input", "line count is too large");
	}
	if (input.issuerSigner === undefined && input.issuerPrivateKey.length === 0) {
		throw new CertificateError("invalid_input", "org signer is missing");
	}
	const testCount = countOf(input.testCount);
	const deps = dependencyBit(input.work.files);
	const testFiles = testFilesBit(
		input.work.files,
		input.policy.policy.testPaths,
	);
	const packagePattern = packageOf(input);
	const signer = signerOf(input);
	const agent = input.agentTouched === true ? 1 : 0;
	if (agent === 1 && signer.length === 0) {
		throw new CertificateError(
			"invalid_input",
			"an agent-touched change needs a human signer",
		);
	}
	const suite = suiteOf(input.checks.suite);
	if (input.checks.test !== input.policy.policy.testCommand) {
		throw new CertificateError(
			"invalid_input",
			"check evidence does not match the policy test command",
		);
	}
	if (
		input.policy.policy.lintCommand.length > 0 &&
		input.checks.lint !== input.policy.policy.lintCommand
	) {
		throw new CertificateError(
			"invalid_input",
			"check evidence does not match the policy lint command",
		);
	}
	if (
		input.policy.policy.typecheckCommand.length > 0 &&
		input.checks.typecheck !== input.policy.policy.typecheckCommand
	) {
		throw new CertificateError(
			"invalid_input",
			"check evidence does not match the policy type-check command",
		);
	}
	const evidence = evidenceDigest(input.checks, suite);
	const secret = secretBit(input.work.diff);
	const claims = claimInputs({
		policy: input.policy,
		work: input.work,
		command: input.policy.policy.testCommand,
		testedAtMs: input.testedAtMs,
		testCount,
		deps,
		testFiles,
		packagePattern,
		evidence,
		suite,
		secret,
		agent,
		signer,
	});
	const freshUntil = addWindow(
		input.testedAtMs,
		input.policy.policy.freshWindowMs,
	);
	const expiresAt = addWindow(freshUntil, input.policy.policy.freshWindowMs);
	const orgSign = input.issuerSigner;
	const issued = issueAgentCertificate({
		issuerId: input.policy.policy.issuerId,
		issuerKeyId: input.policy.policy.issuerKeyId,
		issuerPrivateKey: input.issuerPrivateKey,
		...(orgSign === undefined
			? {}
			: { issuerSign: (message: Uint8Array) => orgSign.sign(message) }),
		agentPublicKey: publicKeyBytesOf(input.agentPrivateKey),
		tier: 1,
		capabilities: ["code"],
		products: ["repo"],
		usdCap: 0n,
		notionalCap: 0n,
		issuedAtMs: input.testedAtMs,
		freshUntilMs: freshUntil,
		expiresAtMs: expiresAt,
		configBytes: input.policy.digest,
		ownerSecret: OWNER,
		claims,
		behavior: {
			invoke(): string {
				return "pass";
			},
		},
		suite: {
			id: "receipt",
			cases: [
				{
					id: "pass",
					input: input.policy.policy.testCommand,
					expected: "pass",
				},
			],
		},
	});
	const record = recordOf(
		input,
		issued.view.certId,
		lines,
		input.policy.policy.testCommand,
		testCount,
		deps,
		testFiles,
		packagePattern,
		evidence,
		suite,
		secret,
		agent,
		signer,
	);
	const recordBody = encodeCbor(recordMap(record));
	const recordSignature = signDomain(
		input.agentPrivateKey,
		DST_CODING_RECORD,
		recordBody,
	);
	const cosign = signCosign(input, recordBody);
	return encodeBundle({
		policyToken: input.policy.token,
		recordBody,
		recordSignature,
		certificate: issued.token,
		claims,
		...(cosign === undefined ? {} : { cosign }),
	});
}

export function parseBundle(token: string): ParsedBundle | undefined {
	const raw = unwrap(CODING_PREFIX, token);
	if (raw === undefined || raw.length > MAX_BUNDLE_BYTES) {
		return undefined;
	}
	let decoded: Cbor;
	try {
		decoded = decodeCanonical(raw);
	} catch {
		return undefined;
	}
	const map = readMap(decoded, [0, 1, 2, 3, 4, 5], [0, 1, 2, 4, 5]);
	if (map === undefined || asUint(map.get(0)) !== 1n) {
		return undefined;
	}
	const policyValue = map.get(1);
	const recordValue = map.get(2);
	const certBytes = asBytes(map.get(4));
	const claimItems = asArray(map.get(5));
	if (
		policyValue === undefined ||
		recordValue === undefined ||
		certBytes === undefined ||
		claimItems === undefined
	) {
		return undefined;
	}
	const record = readRecordEnvelope(recordValue);
	const claims = readClaims(claimItems);
	if (record === undefined || claims === undefined) {
		return undefined;
	}
	const certificate = encodeToken(certBytes);
	if (parseToken(certificate) === undefined) {
		return undefined;
	}
	const cosign = readOptionalCosign(map.get(3));
	if (map.has(3) && cosign === undefined) {
		return undefined;
	}
	return {
		record: record.record,
		recordBody: record.body,
		recordSignature: record.signature,
		policyToken: `acp.${base64UrlEncode(encodeCbor(policyValue))}`,
		certificate,
		claims,
		...(cosign === undefined ? {} : { cosign }),
	};
}

export function rebindCertificate(token: string, certificate: string): string {
	const parsed = requireBundle(token);
	return encodeBundle({
		policyToken: parsed.policyToken,
		recordBody: parsed.recordBody,
		recordSignature: parsed.recordSignature,
		certificate,
		claims: claimInputsFromChecks(parsed.claims),
		...(parsed.cosign === undefined ? {} : { cosign: parsed.cosign }),
	});
}

export function withoutCosign(token: string): string {
	const parsed = requireBundle(token);
	return encodeBundle({
		policyToken: parsed.policyToken,
		recordBody: parsed.recordBody,
		recordSignature: parsed.recordSignature,
		certificate: parsed.certificate,
		claims: claimInputsFromChecks(parsed.claims),
	});
}

export function recordsMatchClaims(
	record: CodingRecord,
	claims: readonly ClaimCheck[],
): boolean {
	const command = claimValue(claims, "coding.command");
	const diff = claimValue(claims, "coding.diff");
	const policy = claimValue(claims, "coding.policy");
	const tested = claimValue(claims, "coding.tested");
	const tree = claimValue(claims, "coding.tree");
	const tests = claimValue(claims, "coding.tests");
	const deps = claimValue(claims, "coding.deps");
	const testFiles = claimValue(claims, "coding.testfiles");
	const packagePattern = claimValue(claims, "coding.package");
	const evidence = claimValue(claims, "coding.evidence");
	const fingerprint = claimValue(claims, "coding.fingerprint");
	const secret = claimValue(claims, "coding.secret");
	const agent = claimValue(claims, "coding.agent");
	const signer = claimValue(claims, "coding.signer");
	const suite = claimValue(claims, "coding.suite");
	return (
		command === record.testCommand &&
		diff instanceof Uint8Array &&
		bytesEqual(diff, record.diffDigest) &&
		policy instanceof Uint8Array &&
		bytesEqual(policy, record.policyDigest) &&
		typeof tested === "bigint" &&
		tested === record.testedAtMs &&
		tree instanceof Uint8Array &&
		bytesEqual(tree, record.treeDigest) &&
		typeof tests === "bigint" &&
		tests === BigInt(record.testCount) &&
		typeof deps === "bigint" &&
		deps === BigInt(record.deps) &&
		typeof testFiles === "bigint" &&
		testFiles === BigInt(record.testFiles) &&
		packagePattern === record.packagePattern &&
		evidence instanceof Uint8Array &&
		bytesEqual(evidence, record.evidence) &&
		fingerprint instanceof Uint8Array &&
		bytesEqual(fingerprint, record.fingerprint) &&
		typeof secret === "bigint" &&
		secret === BigInt(record.secret) &&
		typeof agent === "bigint" &&
		agent === BigInt(record.agent) &&
		signer === record.signer &&
		typeof suite === "bigint" &&
		suite === BigInt(record.suite)
	);
}

function encodeBundle(input: {
	readonly policyToken: string;
	readonly recordBody: Uint8Array;
	readonly recordSignature: Uint8Array;
	readonly certificate: string;
	readonly claims: readonly ClaimInput[];
	readonly cosign?: ParsedCosign;
}): string {
	const policyBytes = unwrap("acp.", input.policyToken);
	const certBytes = unwrap("ac1.", input.certificate);
	if (policyBytes === undefined || certBytes === undefined) {
		throw new CertificateError("invalid_input", "bundle part is malformed");
	}
	const entries: Array<readonly [number, Cbor]> = [
		[0, cInt(1)],
		[1, decodeCanonical(policyBytes)],
		[
			2,
			cMap([
				[0, cInt(1)],
				[1, decodeCanonical(input.recordBody)],
				[2, cBytes(input.recordSignature)],
			]),
		],
	];
	if (input.cosign !== undefined) {
		entries.push([
			3,
			cMap([
				[0, cInt(1)],
				[1, decodeCanonical(input.cosign.body)],
				[2, cBytes(input.cosign.signature)],
			]),
		]);
	}
	entries.push([4, cBytes(certBytes)], [5, claimArray(input.claims)]);
	const bytes = encodeCbor(cMap(entries));
	if (bytes.length > MAX_BUNDLE_BYTES) {
		throw new CertificateError("invalid_input", "coding bundle is too large");
	}
	return `${CODING_PREFIX}${base64UrlEncode(bytes)}`;
}

function claimArray(claims: readonly ClaimInput[]): Cbor {
	return cArray(
		claims.map((claim) =>
			cMap([
				[0, cText(claim.predicate)],
				[1, cBytes(claim.salt)],
				[2, valueCbor(claim.value)],
				[3, encodeClaimProof(proveClaim(claims, claim.predicate))],
			]),
		),
	);
}

function claimInputs(input: {
	readonly policy: SignedPolicy;
	readonly work: WorkView;
	readonly command: string;
	readonly testedAtMs: bigint;
	readonly testCount: number;
	readonly deps: 0 | 1;
	readonly testFiles: 0 | 1;
	readonly packagePattern: string;
	readonly evidence: Uint8Array;
	readonly suite: number;
	readonly secret: 0 | 1;
	readonly agent: 0 | 1;
	readonly signer: string;
}): ClaimInput[] {
	return [
		claim("coding.agent", BigInt(input.agent)),
		claim("coding.command", input.command),
		claim("coding.deps", BigInt(input.deps)),
		claim("coding.diff", input.work.diffDigest),
		claim("coding.package", input.packagePattern),
		claim("coding.evidence", input.evidence),
		claim("coding.fingerprint", input.work.fingerprint),
		claim("coding.policy", input.policy.digest),
		claim("coding.secret", BigInt(input.secret)),
		claim("coding.signer", input.signer),
		claim("coding.suite", BigInt(input.suite)),
		claim("coding.tested", input.testedAtMs),
		claim("coding.testfiles", BigInt(input.testFiles)),
		claim("coding.tests", BigInt(input.testCount)),
		claim("coding.tree", input.work.treeDigest),
	];
}

function claim(predicate: string, value: ClaimValue): ClaimInput {
	return { predicate, salt: salt(), value };
}

function claimInputsFromChecks(checks: readonly ClaimCheck[]): ClaimInput[] {
	return checks.map((check) => ({
		predicate: check.predicate,
		salt: check.salt,
		value: check.value,
	}));
}

function recordOf(
	input: SealInput,
	certId: Uint8Array,
	lines: number,
	command: string,
	testCount: number,
	deps: 0 | 1,
	testFiles: 0 | 1,
	packagePattern: string,
	evidence: Uint8Array,
	suite: number,
	secret: 0 | 1,
	agent: 0 | 1,
	signer: string,
): CodingRecord {
	return {
		policyId: input.policy.policy.policyId,
		policyDigest: input.policy.digest,
		certId,
		diffDigest: input.work.diffDigest,
		treeDigest: input.work.treeDigest,
		testCommand: command,
		testedAtMs: input.testedAtMs,
		exitCode: 0,
		files: input.work.files,
		linesChanged: lines,
		insertions: input.work.insertions,
		deletions: input.work.deletions,
		testCount,
		deps,
		testFiles,
		packagePattern,
		fingerprint: input.work.fingerprint,
		suite,
		evidence,
		secret,
		agent,
		signer,
	};
}

function recordMap(record: CodingRecord): Cbor {
	return cMap([
		[0, cInt(1)],
		[1, cText(record.policyId)],
		[2, cBytes(record.policyDigest)],
		[3, cBytes(record.certId)],
		[4, cBytes(record.diffDigest)],
		[5, cBytes(record.treeDigest)],
		[6, cText(record.testCommand)],
		[7, cInt(record.testedAtMs)],
		[8, cInt(record.exitCode)],
		[9, cArray(record.files.map((file) => cText(file)))],
		[10, cInt(record.linesChanged)],
		[11, cInt(record.insertions)],
		[12, cInt(record.deletions)],
		[13, cInt(record.testCount)],
		[14, cInt(record.deps)],
		[15, cBytes(record.fingerprint)],
		[16, cInt(record.suite)],
		[17, cBytes(record.evidence)],
		[18, cInt(record.secret)],
		[19, cInt(record.agent)],
		[20, cText(record.signer)],
		[21, cInt(record.testFiles)],
		[22, cText(record.packagePattern)],
	]);
}

function readRecordEnvelope(
	value: Cbor,
):
	| { record: CodingRecord; body: Uint8Array; signature: Uint8Array }
	| undefined {
	const envelope = readMap(value, [0, 1, 2], [0, 1, 2]);
	if (envelope === undefined || asUint(envelope.get(0)) !== 1n) {
		return undefined;
	}
	const bodyValue = envelope.get(1);
	const signature = asBytes(envelope.get(2), 64);
	if (bodyValue === undefined || signature === undefined) {
		return undefined;
	}
	const record = readRecord(bodyValue);
	if (record === undefined) {
		return undefined;
	}
	return { record, body: encodeCbor(bodyValue), signature };
}

function readRecord(value: Cbor): CodingRecord | undefined {
	const map = readMap(value, [...range(21), 21, 22], [...range(21), 21, 22]);
	if (map === undefined || asUint(map.get(0)) !== 1n) {
		return undefined;
	}
	const policyId = asText(map.get(1));
	const policyDigest = asBytes(map.get(2), 32);
	const certId = asBytes(map.get(3), 32);
	const diffDigest = asBytes(map.get(4), 32);
	const treeDigest = asBytes(map.get(5), 32);
	const testCommand = asText(map.get(6));
	const testedAtMs = asUint(map.get(7));
	const exitCode = asUint(map.get(8));
	const files = readFiles(map.get(9));
	const linesChanged = readSafe(map.get(10));
	const insertions = readSafe(map.get(11));
	const deletions = readSafe(map.get(12));
	const testCount = readTestCount(map.get(13));
	const deps = readBit(map.get(14));
	const testFiles = readBit(map.get(21));
	const packagePattern = readPackage(map.get(22));
	const fingerprint = asBytes(map.get(15), 32);
	const suite = readSuite(map.get(16));
	const evidence = asBytes(map.get(17), 32);
	const secret = readBit(map.get(18));
	const agent = readBit(map.get(19));
	const signer = readSigner(map.get(20));
	if (
		policyId === undefined ||
		policyDigest === undefined ||
		certId === undefined ||
		diffDigest === undefined ||
		treeDigest === undefined ||
		testCommand === undefined ||
		testedAtMs === undefined ||
		exitCode === undefined ||
		files === undefined ||
		linesChanged === undefined ||
		insertions === undefined ||
		deletions === undefined ||
		testCount === undefined ||
		deps === undefined ||
		testFiles === undefined ||
		packagePattern === undefined ||
		fingerprint === undefined ||
		suite === undefined ||
		evidence === undefined ||
		secret === undefined ||
		agent === undefined ||
		signer === undefined ||
		(agent === 1 && signer.length === 0) ||
		!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/.test(policyId) ||
		exitCode > 255n ||
		linesChanged !== insertions + deletions ||
		testCommand.length < 1 ||
		testCommand.includes("\0")
	) {
		return undefined;
	}
	return {
		policyId,
		policyDigest,
		certId,
		diffDigest,
		treeDigest,
		testCommand,
		testedAtMs,
		exitCode: Number(exitCode),
		files,
		linesChanged,
		insertions,
		deletions,
		testCount,
		deps,
		testFiles,
		packagePattern,
		fingerprint,
		suite,
		evidence,
		secret,
		agent,
		signer,
	};
}

export function bundleTestCount(token: string): number | undefined {
	return parseBundle(token)?.record.testCount;
}

export function highestTestCount(message: string): number | undefined {
	const tokens = trailerTokens(message);
	if (tokens.length === 0) {
		return undefined;
	}
	let count: number | undefined;
	for (const token of tokens) {
		const next = bundleTestCount(token);
		if (next === undefined) {
			return undefined;
		}
		if (count === undefined || next > count) {
			count = next;
		}
	}
	return count;
}

function readFiles(value: Cbor | undefined): string[] | undefined {
	const items = asArray(value);
	if (items === undefined || items.length > MAX_PATHS) {
		return undefined;
	}
	const files: string[] = [];
	for (const item of items) {
		const file = asText(item);
		if (
			file === undefined ||
			file.length < 1 ||
			file.length > MAX_PATH_LENGTH ||
			file.includes("\0")
		) {
			return undefined;
		}
		const previous = files[files.length - 1];
		if (previous !== undefined && previous >= file) {
			return undefined;
		}
		files.push(file);
	}
	return files;
}

function readClaims(items: readonly Cbor[]): ClaimCheck[] | undefined {
	const checks: ClaimCheck[] = [];
	for (const item of items) {
		const map = readMap(item, [0, 1, 2, 3], [0, 1, 2, 3]);
		if (map === undefined) {
			return undefined;
		}
		const predicate = asText(map.get(0));
		const salt = asBytes(map.get(1), 32);
		const value = readValue(map.get(2));
		const proofValue = map.get(3);
		const proof =
			proofValue === undefined ? undefined : decodeClaimProof(proofValue);
		if (
			predicate === undefined ||
			salt === undefined ||
			value === undefined ||
			proof === undefined
		) {
			return undefined;
		}
		checks.push({ predicate, salt, value, proof });
	}
	return checks;
}

function readOptionalCosign(value: Cbor | undefined): ParsedCosign | undefined {
	if (value === undefined) {
		return undefined;
	}
	const envelope = readMap(value, [0, 1, 2], [0, 1, 2]);
	if (envelope === undefined || asUint(envelope.get(0)) !== 1n) {
		return undefined;
	}
	const bodyValue = envelope.get(1);
	const signature = asBytes(envelope.get(2), 64);
	if (bodyValue === undefined || signature === undefined) {
		return undefined;
	}
	const bodyMap = readMap(bodyValue, [0, 1, 2, 3], [0, 1, 2, 3]);
	if (bodyMap === undefined || asUint(bodyMap.get(0)) !== 1n) {
		return undefined;
	}
	const recordDigest = asBytes(bodyMap.get(1), 32);
	const signerId = asText(bodyMap.get(2));
	const signedAtMs = asUint(bodyMap.get(3));
	if (
		recordDigest === undefined ||
		signerId === undefined ||
		signedAtMs === undefined ||
		!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/.test(signerId)
	) {
		return undefined;
	}
	return {
		body: encodeCbor(bodyValue),
		signature,
		recordDigest,
		signerId,
		signedAtMs,
	};
}

function signCosign(
	input: SealInput,
	recordBody: Uint8Array,
): ParsedCosign | undefined {
	if (input.humanPrivateKey === undefined) {
		return undefined;
	}
	const signerId = signerOf(input);
	assertToken(signerId, "humanId");
	const digest = sha256([recordBody]);
	const body = encodeCbor(
		cMap([
			[0, cInt(1)],
			[1, cBytes(digest)],
			[2, cText(signerId)],
			[3, cInt(input.testedAtMs)],
		]),
	);
	return {
		body,
		signature: signDomain(input.humanPrivateKey, DST_CODING_COSIGN, body),
		recordDigest: digest,
		signerId,
		signedAtMs: input.testedAtMs,
	};
}

function valueCbor(value: ClaimValue): Cbor {
	if (typeof value === "bigint") {
		return cInt(value);
	}
	if (typeof value === "string") {
		return cText(value);
	}
	return cBytes(value);
}

function readValue(value: Cbor | undefined): ClaimValue | undefined {
	if (value === undefined) {
		return undefined;
	}
	if (value.type === "int") {
		return value.value;
	}
	if (value.type === "text") {
		return value.value;
	}
	if (value.type === "bytes") {
		return value.value;
	}
	return undefined;
}

function claimValue(
	claims: readonly ClaimCheck[],
	predicate: string,
): ClaimValue | undefined {
	return claims.find((claim) => claim.predicate === predicate)?.value;
}

function readTestCount(value: Cbor | undefined): number | undefined {
	const parsed = asUint(value);
	if (parsed === undefined || parsed > BigInt(MAX_TEST_COUNT)) {
		return undefined;
	}
	return Number(parsed);
}

function signerOf(input: SealInput): string {
	if (input.humanPrivateKey === undefined) {
		return "";
	}
	const signer = input.humanId ?? "human";
	assertToken(signer, "humanId");
	return signer;
}

function suiteOf(value: number): number {
	if (!suiteOk(value)) {
		throw new CertificateError("invalid_input", "check evidence is invalid");
	}
	return value;
}

function readSuite(value: Cbor | undefined): number | undefined {
	const parsed = asUint(value);
	if (parsed === undefined || parsed > BigInt(SUITE_MAX)) {
		return undefined;
	}
	return Number(parsed);
}

function readSigner(value: Cbor | undefined): string | undefined {
	const signer = asText(value);
	if (signer === undefined) {
		return undefined;
	}
	if (signer.length === 0) {
		return "";
	}
	if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/.test(signer)) {
		return undefined;
	}
	return signer;
}

function readBit(value: Cbor | undefined): 0 | 1 | undefined {
	const parsed = asUint(value);
	if (parsed === 0n) {
		return 0;
	}
	if (parsed === 1n) {
		return 1;
	}
	return undefined;
}

function countOf(value: number | undefined): number {
	const count = value ?? 0;
	if (!Number.isInteger(count) || count < 0 || count > MAX_TEST_COUNT) {
		throw new CertificateError("invalid_input", "test count must fit in u32");
	}
	return count;
}

function readSafe(value: Cbor | undefined): number | undefined {
	const parsed = asUint(value);
	if (parsed === undefined || parsed > BigInt(Number.MAX_SAFE_INTEGER)) {
		return undefined;
	}
	return Number(parsed);
}

function addWindow(base: bigint, window: bigint): bigint {
	const sum = base + window;
	if (sum >= 2n ** 64n) {
		throw new CertificateError(
			"invalid_input",
			"freshness window overflows u64",
		);
	}
	return sum;
}

function salt(): Uint8Array {
	const bytes = new Uint8Array(32);
	const webcrypto = globalThis.crypto;
	if (webcrypto === undefined) {
		throw new CertificateError(
			"invalid_input",
			"crypto.getRandomValues is unavailable",
		);
	}
	webcrypto.getRandomValues(bytes);
	return bytes;
}

function requireBundle(token: string): ParsedBundle {
	const parsed = parseBundle(token);
	if (parsed === undefined) {
		throw new CertificateError("malformed", "coding bundle is malformed");
	}
	return parsed;
}

function unwrap(prefix: string, token: string): Uint8Array | undefined {
	if (!token.startsWith(prefix) || token.length === prefix.length) {
		return undefined;
	}
	return base64UrlDecodeStrict(token.slice(prefix.length));
}

function packageOf(input: SealInput): string {
	const pattern = input.packagePattern ?? "";
	if (!packageOk(pattern)) {
		throw new CertificateError("invalid_input", "package pattern is invalid");
	}
	const packages = input.policy.policy.packages;
	if (packages.length === 0) {
		if (pattern.length > 0) {
			throw new CertificateError(
				"invalid_input",
				"package pattern requires policy packages",
			);
		}
		return "";
	}
	if (!packages.includes(pattern)) {
		throw new CertificateError(
			"invalid_input",
			"package pattern is not in the policy",
		);
	}
	return pattern;
}

function packageOk(value: string): boolean {
	if (value.length === 0) {
		return true;
	}
	if (
		value.length > MAX_GLOB_LENGTH ||
		value.includes("\\") ||
		value.includes("\0")
	) {
		return false;
	}
	return value.split("/").every((part) => part.length > 0 && part !== "..");
}

function readPackage(value: Cbor | undefined): string | undefined {
	const text = asText(value);
	if (text === undefined || !packageOk(text)) {
		return undefined;
	}
	return text;
}

function range(length: number): number[] {
	return Array.from({ length }, (_item, index) => index);
}
