/**
 * Offline merge gate. One pass checks the v1.1 certificate, the coding
 * record, the exact diff, the test-count floor, the dependency bit, the
 * test-file bit, and any required human co-signature. It does not consult
 * the status registry and it does not upload source.
 */

import { type AsOf, freshnessClock } from "../native/hook.js";
import { issuersFromTrust, type TrustRoot, trustAllows } from "../trust.js";
import { bytesEqual, concat } from "../v1_1/bytes.js";
import { parseToken } from "../v1_1/cert.js";
import { sha256 } from "../v1_1/domain.js";
import { verifyMessage } from "../v1_1/ed25519.js";
import { assertNever, type IssuerKeyset } from "../v1_1/types.js";
import { verifyCertificate } from "../v1_1/verify.js";
import { evidenceDigest, requiredSuite, resolveChecks } from "./checks.js";
import { dependencyBit } from "./deps.js";
import type { CheckMark, GateChecks, GateReason } from "./domain.js";
import {
	checksOf,
	DST_CODING_COSIGN,
	DST_CODING_RECORD,
	trailerTokens,
} from "./domain.js";
import { runCommand, runCommandAtRevision } from "./exec.js";
import {
	commitMessage,
	headOid,
	parentOf,
	readCommit,
	readStaged,
	revList,
	scopeWork,
	showFile,
	type WorkView,
} from "./git.js";
import { globMatch } from "./glob.js";
import { readPendingTokens } from "./hook.js";
import {
	type CodingPolicy,
	openPolicy,
	requiresHuman,
	scopeOf,
} from "./policy.js";
import {
	highestTestCount,
	type ParsedBundle,
	parseBundle,
	recordsMatchClaims,
} from "./record.js";
import { secretBit } from "./secrets.js";
import { testFilesBit } from "./testfiles.js";

export type TestsDetail = "ok" | "drop" | "exit" | "unproven";

export type GateResult = {
	readonly ok: boolean;
	readonly reason?: GateReason;
	readonly rev?: string;
	readonly checked: number;
	readonly failed: number;
	readonly checks: GateChecks;
	readonly testCount?: number;
	readonly baseline?: number;
	readonly testsDetail: TestsDetail;
	readonly diffCompared: boolean;
	readonly issuerId?: string;
	readonly keyId?: string;
};

export type GateOptions = {
	readonly repo: string;
	readonly issuers: readonly IssuerKeyset[];
	readonly rev?: string;
	readonly base?: string;
	readonly staged?: boolean;
	readonly token?: string;
	readonly nowMs?: bigint;
	readonly asOf?: AsOf;
	readonly trust?: TrustRoot;
	readonly verifyTests?: boolean;
};

type Verdict = {
	readonly reason?: GateReason;
	readonly checks: GateChecks;
	readonly testCount?: number;
	readonly baseline?: number;
	readonly testsDetail: TestsDetail;
	readonly diffCompared: boolean;
	readonly issuerId?: string;
	readonly keyId?: string;
};

type CosignState = "absent" | "valid" | "invalid";

type InternalReason = GateReason | "stale_cert" | "stale_window";

type GateContext = {
	readonly repo: string;
	readonly issuers: readonly IssuerKeyset[];
	readonly nowMs: bigint;
	readonly asOf?: AsOf;
	readonly verifyTests: boolean;
	readonly trust?: TrustRoot;
};

const REASON_ORDER: readonly InternalReason[] = [
	"missing",
	"skipped",
	"retired",
	"tampered",
	"tests_failed",
	"checks",
	"secret",
	"revoked",
	"stale_cert",
	"record_mismatch",
	"out_of_scope",
	"test_count",
	"deps",
	"test_files",
	"human_required",
	"stale_window",
];

export function runGate(options: GateOptions): GateResult {
	const nowMs = options.nowMs ?? BigInt(Date.now());
	const context = contextOf(options, nowMs);
	if (options.staged === true) {
		const verdict = judgeTokens(
			context,
			readStaged(options.repo),
			readPendingTokens(options.repo) ?? [],
			baselineAt(options.repo, "HEAD"),
			":package.json",
			undefined,
		);
		return finish(verdict, "staged", 1);
	}
	const head = options.rev ?? "HEAD";
	if (options.base !== undefined) {
		const revs = revList(options.repo, options.base, head);
		if (revs.length === 0) {
			return {
				ok: true,
				checked: 0,
				failed: 0,
				checks: checksOf("pass"),
				testsDetail: "ok",
				diffCompared: false,
			};
		}
		let failed = 0;
		let first: Verdict | undefined;
		let firstRev: string | undefined;
		let passed: Verdict | undefined;
		let passedRev: string | undefined;
		for (const rev of revs) {
			const verdict = judgeRev(context, rev, undefined);
			if (verdict.reason !== undefined) {
				failed += 1;
				if (first === undefined) {
					first = verdict;
					firstRev = rev;
				}
				continue;
			}
			if (verdict.issuerId !== undefined && verdict.keyId !== undefined) {
				passed = verdict;
				passedRev = rev;
			}
		}
		if (first !== undefined && firstRev !== undefined) {
			return finish(first, firstRev, revs.length, failed);
		}
		if (passed !== undefined && passedRev !== undefined) {
			return finish(passed, passedRev, revs.length, 0);
		}
		return {
			ok: true,
			checked: revs.length,
			failed: 0,
			checks: checksOf("pass"),
			testsDetail: "ok",
			diffCompared: true,
		};
	}
	const rev = headOid(options.repo, head);
	const verdict = judgeRev(context, rev, options.token);
	return finish(verdict, rev, 1);
}

function contextOf(options: GateOptions, nowMs: bigint): GateContext {
	return {
		repo: options.repo,
		issuers:
			options.trust === undefined
				? options.issuers
				: issuersFromTrust(options.trust),
		nowMs,
		...(options.asOf === undefined ? {} : { asOf: options.asOf }),
		verifyTests: options.verifyTests === true,
		...(options.trust === undefined ? {} : { trust: options.trust }),
	};
}

function judgeRev(
	context: GateContext,
	rev: string,
	token: string | undefined,
): Verdict {
	const carried =
		token === undefined
			? trailerTokens(commitMessage(context.repo, rev))
			: [token];
	const parent = parentOf(context.repo, rev);
	const baseline =
		parent === undefined ? undefined : baselineAt(context.repo, parent);
	return judgeTokens(
		context,
		readCommit(context.repo, rev),
		token !== undefined && token.length === 0 ? [] : carried,
		baseline,
		`${rev}:package.json`,
		rev,
	);
}

function judgeTokens(
	context: GateContext,
	work: WorkView,
	tokens: readonly string[],
	baseline: number | undefined,
	packageSpec: string,
	treeRev: string | undefined,
): Verdict {
	const rerun: RerunCache = {};
	if (tokens.length === 0) {
		return structural("missing");
	}
	const first = parseBundle(tokens[0] ?? "");
	if (first === undefined) {
		return structural("tampered");
	}
	const policy = openPolicy(first.policyToken, context.issuers);
	if (policy === undefined) {
		return structural("tampered");
	}
	if (policy.policy.packages.length === 0) {
		if (tokens.length !== 1) {
			return structural("tampered");
		}
		return judgeWork(
			context,
			work,
			tokens[0] ?? "",
			baseline,
			packageSpec,
			rerun,
			work,
			treeRev,
		);
	}
	return judgePackages(
		context,
		work,
		tokens,
		policy.policy,
		policy.digest,
		baseline,
		packageSpec,
		rerun,
		treeRev,
	);
}

function judgePackages(
	context: GateContext,
	work: WorkView,
	tokens: readonly string[],
	policy: CodingPolicy,
	policyDigest: Uint8Array,
	baseline: number | undefined,
	packageSpec: string,
	rerun: RerunCache,
	treeRev: string | undefined,
): Verdict {
	const byPattern = new Map<string, string>();
	for (const token of tokens) {
		const bundle = parseBundle(token);
		if (
			bundle === undefined ||
			!bytesEqual(bundle.record.policyDigest, policyDigest)
		) {
			return structural("tampered");
		}
		const pattern = bundle.record.packagePattern;
		if (!policy.packages.includes(pattern) || byPattern.has(pattern)) {
			return structural("tampered");
		}
		byPattern.set(pattern, token);
	}
	const uncovered = work.files.filter(
		(file) => !policy.packages.some((pattern) => globMatch(pattern, file)),
	);
	if (uncovered.length > 0) {
		return structural("missing");
	}
	let passed: Verdict | undefined;
	for (const pattern of policy.packages) {
		const slice = scopeWork(work, pattern);
		const token = byPattern.get(pattern);
		if (slice.files.length === 0) {
			if (token !== undefined) {
				return structural("tampered");
			}
			continue;
		}
		if (token === undefined) {
			return structural("missing");
		}
		const verdict = judgeWork(
			context,
			slice,
			token,
			baseline,
			packageSpec,
			rerun,
			work,
			treeRev,
		);
		if (verdict.reason !== undefined) {
			return verdict;
		}
		passed = verdict;
	}
	return (
		passed ?? {
			checks: checksOf("pass"),
			testsDetail: "ok",
			diffCompared: true,
		}
	);
}

type RerunCache = { exitCode?: number };

function judgeWork(
	context: GateContext,
	work: WorkView,
	token: string,
	baseline: number | undefined,
	packageSpec: string,
	rerun: RerunCache,
	commit: WorkView,
	treeRev: string | undefined,
): Verdict {
	if (token.length === 0) {
		return structural("missing");
	}
	const bundle = parseBundle(token);
	if (bundle === undefined) {
		return structural("tampered");
	}
	const policy = openPolicy(bundle.policyToken, context.issuers);
	if (policy === undefined) {
		return structural("tampered");
	}
	if (
		!bytesEqual(policy.digest, bundle.record.policyDigest) ||
		bundle.record.policyId !== policy.policy.policyId ||
		bundle.record.testCommand !== policy.policy.testCommand ||
		!packageMatches(policy.policy, bundle.record.packagePattern)
	) {
		return structural("tampered");
	}
	const clock = freshnessClock(
		context.asOf,
		context.nowMs,
		bundle.record.testedAtMs,
	);
	const verified = verifyCertificate(bundle.certificate, {
		issuers: context.issuers,
		nowMs: clock,
		claims: bundle.claims,
	});
	const recordSigned =
		verified.meet !== undefined &&
		bytesEqual(verified.meet.certId, bundle.record.certId) &&
		recordsMatchClaims(bundle.record, bundle.claims) &&
		verifyMessage(
			verified.meet.agentPublicKey,
			concat([DST_CODING_RECORD, bundle.recordBody]),
			bundle.recordSignature,
		);
	const signature = mark(
		recordSigned &&
			verified.state !== "rejected" &&
			verified.meet !== undefined,
	);
	const diffMatches =
		bytesEqual(work.fingerprint, bundle.record.fingerprint) &&
		sameList(work.files, bundle.record.files) &&
		work.insertions === bundle.record.insertions &&
		work.deletions === bundle.record.deletions;
	const resolved = resolveChecks(
		policy.policy,
		showFile(context.repo, packageSpec),
	);
	const evidenceOk =
		!resolved.invalidPackage &&
		(bundle.record.suite & requiredSuite(resolved.commands)) ===
			requiredSuite(resolved.commands) &&
		bytesEqual(
			bundle.record.evidence,
			evidenceDigest(resolved.commands, bundle.record.suite),
		);
	const scanned = secretBit(work.diff);
	const windowFresh =
		clock >= bundle.record.testedAtMs &&
		clock - bundle.record.testedAtMs < policy.policy.freshWindowMs;
	const certFresh =
		verified.meet !== undefined &&
		clock < verified.meet.freshUntilMs &&
		clock < verified.meet.expiresAtMs;
	const timeKnown =
		verified.state === "stale" ||
		verified.state === "expired" ||
		(recordSigned && !windowFresh) ||
		(recordSigned && !certFresh && verified.meet !== undefined);
	const freshness = mark(!timeKnown);
	const diff = mark(diffMatches);
	const blast = mark(
		scopeOf(policy.policy, work.files, work.insertions + work.deletions) ===
			undefined &&
			scopeOf(
				policy.policy,
				commit.files,
				commit.insertions + commit.deletions,
			) === undefined,
	);
	const cosign = cosignState(policy.policy, bundle);
	const actualDeps = dependencyBit(work.files);
	const actualTestFiles = testFilesBit(work.files, policy.policy.testPaths);
	const trusted = signature === "pass" && diffMatches;
	const dropped = baseline !== undefined && bundle.record.testCount < baseline;
	let testsDetail: TestsDetail = "ok";
	if (!trusted) {
		testsDetail = "unproven";
	} else if (bundle.record.exitCode !== 0) {
		testsDetail = "exit";
	} else if (dropped && cosign !== "valid") {
		testsDetail = "drop";
	}
	if (
		testsDetail === "ok" &&
		(context.verifyTests || policy.policy.verifyTests) &&
		policyExitCode(context.repo, policy.policy.testCommand, treeRev, rerun) !==
			0
	) {
		testsDetail = "exit";
	}
	const tests = mark(testsDetail === "ok");
	const waived = trusted && cosign === "valid";
	let deps: CheckMark = "pass";
	if (trusted && actualDeps !== bundle.record.deps) {
		deps = "fail";
	} else if (trusted && actualDeps === 1 && !waived) {
		deps = "fail";
	}
	let testfiles: CheckMark = "pass";
	if (trusted && actualTestFiles !== bundle.record.testFiles) {
		testfiles = "fail";
	} else if (trusted && actualTestFiles === 1 && !waived) {
		testfiles = "fail";
	}
	const trust = trustMark(context.trust, bundle.certificate, signature);
	const protectedNeed = requiresHuman(policy.policy, work.files);
	const agentNeed = bundle.record.agent === 1;
	const signerAgrees =
		bundle.record.signer.length === 0
			? bundle.record.agent === 0
			: cosign === "valid" && bundle.cosign?.signerId === bundle.record.signer;
	const humanNeed =
		protectedNeed ||
		testsDetail === "drop" ||
		deps === "fail" ||
		testfiles === "fail" ||
		agentNeed ||
		bundle.record.signer.length > 0;
	let human: CheckMark = "pass";
	if (
		cosign === "invalid" ||
		(humanNeed && cosign !== "valid") ||
		!signerAgrees
	) {
		human = "fail";
	}
	const revocation = mark(verified.state !== "revoked");
	const suite = mark(signature === "fail" || evidenceOk);
	const secrets = mark(scanned === 0 && bundle.record.secret === 0);
	const checks: GateChecks = {
		signature,
		trust,
		freshness,
		diff,
		blast,
		tests,
		deps,
		testfiles,
		human,
		revocation,
		suite,
		secrets,
	};
	const reasons: InternalReason[] = [];
	if (trust === "fail") {
		reasons.push("retired");
	}
	if (
		signature === "fail" ||
		(trusted && actualDeps !== bundle.record.deps) ||
		(trusted && actualTestFiles !== bundle.record.testFiles)
	) {
		reasons.push("tampered");
	}
	if (bundle.record.exitCode !== 0 || testsDetail === "exit") {
		reasons.push("tests_failed");
	}
	if (!evidenceOk) {
		reasons.push("checks");
	}
	if (scanned !== bundle.record.secret) {
		reasons.push("tampered");
	}
	if (scanned === 1 || bundle.record.secret === 1) {
		reasons.push("secret");
	}
	if (verified.state === "revoked") {
		reasons.push("revoked");
	}
	if (verified.state === "stale" || verified.state === "expired") {
		reasons.push("stale_cert");
	}
	if (!diffMatches) {
		reasons.push("record_mismatch");
	}
	if (blast === "fail") {
		reasons.push("out_of_scope");
	}
	if (testsDetail === "drop") {
		reasons.push("test_count");
	}
	if (deps === "fail" && actualDeps === 1) {
		reasons.push("deps");
	}
	if (testfiles === "fail" && actualTestFiles === 1) {
		reasons.push("test_files");
	}
	if (cosign === "invalid") {
		reasons.push("tampered");
	} else if ((humanNeed && cosign !== "valid") || !signerAgrees) {
		reasons.push("human_required");
	}
	if (!windowFresh && verified.state === "fresh") {
		reasons.push("stale_window");
	}
	const reason =
		firstReason(reasons) ?? (failedCheck(checks) ? "tampered" : undefined);
	return {
		...(reason === undefined ? {} : { reason }),
		checks,
		testCount: bundle.record.testCount,
		...(baseline === undefined ? {} : { baseline }),
		testsDetail,
		diffCompared: true,
		issuerId: policy.policy.issuerId,
		keyId: policy.policy.issuerKeyId,
	};
}

function packageMatches(policy: CodingPolicy, pattern: string): boolean {
	if (policy.packages.length === 0) {
		return pattern.length === 0;
	}
	return policy.packages.includes(pattern);
}

function trustMark(
	trust: TrustRoot | undefined,
	certificate: string,
	signature: CheckMark,
): CheckMark {
	if (trust === undefined || signature !== "pass") {
		return "pass";
	}
	const parsed = parseToken(certificate);
	const cert = parsed?.certs[0];
	if (cert === undefined || cert.kind !== "agent") {
		return "fail";
	}
	return trustAllows(trust, cert.issuerId, cert.issuerKeyId, cert.issuedAtMs)
		? "pass"
		: "fail";
}

function cosignState(policy: CodingPolicy, bundle: ParsedBundle): CosignState {
	const cosign = bundle.cosign;
	if (cosign === undefined) {
		return "absent";
	}
	if (
		!bytesEqual(cosign.recordDigest, sha256([bundle.recordBody])) ||
		cosign.signedAtMs < bundle.record.testedAtMs
	) {
		return "invalid";
	}
	const message = concat([DST_CODING_COSIGN, cosign.body]);
	const matched = policy.humanKeys.some((key) =>
		verifyMessage(key, message, cosign.signature),
	);
	return matched ? "valid" : "invalid";
}

function firstReason(
	reasons: readonly InternalReason[],
): GateReason | undefined {
	for (const candidate of REASON_ORDER) {
		if (!reasons.includes(candidate)) {
			continue;
		}
		switch (candidate) {
			case "stale_cert":
			case "stale_window":
				return "stale";
			case "missing":
			case "skipped":
			case "retired":
			case "tampered":
			case "tests_failed":
			case "checks":
			case "secret":
			case "revoked":
			case "record_mismatch":
			case "out_of_scope":
			case "test_count":
			case "deps":
			case "test_files":
			case "human_required":
			case "stale":
				return candidate;
			default:
				return assertNever(candidate);
		}
	}
	return undefined;
}

function baselineAt(repo: string, rev: string): number | undefined {
	try {
		return baselineFromMessage(commitMessage(repo, rev));
	} catch {
		return undefined;
	}
}

function baselineFromMessage(message: string): number | undefined {
	return highestTestCount(message);
}

function failedCheck(checks: GateChecks): boolean {
	return (
		checks.signature === "fail" ||
		checks.trust === "fail" ||
		checks.freshness === "fail" ||
		checks.diff === "fail" ||
		checks.blast === "fail" ||
		checks.tests === "fail" ||
		checks.deps === "fail" ||
		checks.testfiles === "fail" ||
		checks.human === "fail" ||
		checks.revocation === "fail" ||
		checks.suite === "fail" ||
		checks.secrets === "fail"
	);
}

function policyExitCode(
	repo: string,
	command: string,
	treeRev: string | undefined,
	cache: RerunCache,
): number {
	if (cache.exitCode !== undefined) {
		return cache.exitCode;
	}
	const result =
		treeRev === undefined
			? runCommand(repo, command)
			: runCommandAtRevision(repo, treeRev, command);
	cache.exitCode = result.exitCode;
	return result.exitCode;
}

function mark(ok: boolean): CheckMark {
	return ok ? "pass" : "fail";
}

function structural(reason: "missing" | "tampered"): Verdict {
	return {
		reason,
		checks: {
			signature: "fail",
			trust: "pass",
			freshness: "pass",
			diff: "pass",
			blast: "pass",
			tests: "fail",
			deps: "pass",
			testfiles: "pass",
			human: "pass",
			revocation: "pass",
			suite: "pass",
			secrets: "pass",
		},
		testsDetail: "unproven",
		diffCompared: false,
	};
}

function sameList(left: readonly string[], right: readonly string[]): boolean {
	if (left.length !== right.length) {
		return false;
	}
	return left.every((item, index) => item === right[index]);
}

function finish(
	verdict: Verdict,
	rev: string,
	checked: number,
	failed = verdict.reason === undefined ? 0 : 1,
): GateResult {
	const issuer =
		verdict.issuerId === undefined || verdict.keyId === undefined
			? {}
			: { issuerId: verdict.issuerId, keyId: verdict.keyId };
	if (verdict.reason === undefined) {
		return {
			ok: true,
			checked,
			failed: 0,
			checks: verdict.checks,
			...(verdict.testCount === undefined
				? {}
				: { testCount: verdict.testCount }),
			...(verdict.baseline === undefined ? {} : { baseline: verdict.baseline }),
			testsDetail: verdict.testsDetail,
			diffCompared: verdict.diffCompared,
			...issuer,
		};
	}
	return {
		ok: false,
		reason: verdict.reason,
		rev,
		checked,
		failed,
		checks: verdict.checks,
		...(verdict.testCount === undefined
			? {}
			: { testCount: verdict.testCount }),
		...(verdict.baseline === undefined ? {} : { baseline: verdict.baseline }),
		testsDetail: verdict.testsDetail,
		diffCompared: verdict.diffCompared,
		...issuer,
	};
}
