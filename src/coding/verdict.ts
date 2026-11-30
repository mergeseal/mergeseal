/**
 * Plain-English verdict. Each check is pass or fail. There is no score.
 */

import { assertNever } from "../v1_1/types.js";
import { CHECKS, type CheckName, type GateChecks } from "./domain.js";
import type { TestsDetail } from "./gate.js";

export type VerdictInput = {
	readonly ok: boolean;
	readonly checks: GateChecks;
	readonly warnOnly?: boolean;
	readonly checked: number;
	readonly failed: number;
	readonly testCount?: number;
	readonly baseline?: number;
	readonly testsDetail: TestsDetail;
	readonly diffCompared: boolean;
	readonly reason?: string;
};

export function explainVerdict(input: VerdictInput): string {
	const lines = [
		`Certificate check: ${input.ok ? "pass" : "fail"}`,
		`Checked ${input.checked} commit${input.checked === 1 ? "" : "s"}, ${input.failed} failed.`,
	];
	if (input.warnOnly === true && !input.ok) {
		lines.push("This is a warning. The offline gate would block this change.");
	}
	for (const name of CHECKS) {
		lines.push(sentence(name, input));
	}
	return lines.join("\n");
}

function sentence(name: CheckName, input: VerdictInput): string {
	const mark = input.checks[name];
	switch (name) {
		case "signature":
			return mark === "pass"
				? "Signature: pass. The certificate and the coding record both verify."
				: "Signature: fail. A signature or the certificate binding does not verify.";
		case "trust":
			return mark === "pass"
				? "Trust root: pass. This check did not find a retired key signing at or after its cutoff."
				: "Trust root: fail. A retired signing key issued this commit at or after its retirement cutoff.";
		case "freshness":
			return mark === "pass"
				? "Freshness: pass. This check did not find a stale test time."
				: "Freshness: fail. The test is outside the freshness window.";
		case "diff":
			if (mark === "fail") {
				return "Diff match: fail. The changed files do not match the certificate fingerprint.";
			}
			if (!input.diffCompared) {
				return "Diff match: pass. This check did not find a commit diff that differs from the certificate.";
			}
			return "Diff match: pass. The commit diff matches the certificate.";
		case "blast":
			return mark === "pass"
				? "Blast radius: pass. This check did not find a change outside the caps."
				: "Blast radius: fail. The change exceeds the file cap, the line cap, or the allowed paths.";
		case "tests":
			return testsSentence(mark, input);
		case "deps":
			return mark === "pass"
				? "Dependency flag: pass. This check did not find an unsigned lockfile or manifest change."
				: "Dependency flag: fail. A lockfile or manifest changed without a human co-signature, or the dependency bit does not match the change.";
		case "testfiles":
			return mark === "pass"
				? "Test-file flag: pass. This check did not find an unsigned test-file edit."
				: "Test-file flag: fail. A test file changed without a human co-signature, or the test-file bit does not match the change.";
		case "human":
			return mark === "pass"
				? "Human co-sign: pass. A required co-signature is present, or none is required."
				: "Human co-sign: fail. A human co-signature is required and is missing or invalid.";
		case "revocation":
			return mark === "pass"
				? "Revocation: pass. This check did not find a revoked certificate."
				: "Revocation: fail. This certificate is revoked.";
		case "suite":
			if (mark === "pass") {
				return "Checks: pass. This check did not find missing check evidence.";
			}
			if (input.reason === "skipped") {
				return "Checks: fail. The commit skipped the hook, so the checks did not run.";
			}
			return "Checks: fail. A configured test, linter, or type-check has no passing evidence.";
		case "secrets":
			return mark === "pass"
				? "Secret scan: pass. This check did not find a common key pattern."
				: "Secret scan: fail. An added line matches a common key pattern.";
		default:
			return assertNever(name);
	}
}

function testsSentence(mark: "pass" | "fail", input: VerdictInput): string {
	if (mark === "pass") {
		return "Test-count floor: pass. The recorded test count does not drop below the baseline.";
	}
	if (
		input.testsDetail === "drop" &&
		input.testCount !== undefined &&
		input.baseline !== undefined
	) {
		return `Test-count floor: fail. The test count ${input.testCount} is below the baseline ${input.baseline}, and no human co-signed.`;
	}
	if (input.testsDetail === "exit") {
		return "Test-count floor: fail. The recorded test command did not exit 0.";
	}
	return "Test-count floor: fail. The test count is not established for this change.";
}
