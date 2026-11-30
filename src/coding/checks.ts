/**
 * Evidence that the configured tests, linter, and type-check ran.
 * The receipt stores a bitfield and one digest, not command output.
 */

import { utf8 } from "../v1_1/bytes.js";
import { sha256 } from "../v1_1/domain.js";
import { MAX_COMMAND_LENGTH } from "./domain.js";
import type { CodingPolicy } from "./policy.js";

export const SUITE_TEST = 1;
export const SUITE_LINT = 2;
export const SUITE_TYPECHECK = 4;
export const SUITE_REPO_TEST = 8;
export const SUITE_MAX = 15;

export type CheckCommands = {
	readonly test: string;
	readonly lint: string;
	readonly typecheck: string;
	readonly repoTest: string;
};

export type ResolvedChecks = {
	readonly commands: CheckCommands;
	readonly invalidPackage: boolean;
};

export function resolveChecks(
	policy: CodingPolicy,
	packageJson: string | undefined,
): ResolvedChecks {
	const scripts = readScripts(packageJson);
	if (scripts === undefined) {
		return {
			commands: emptyCommands(policy.testCommand),
			invalidPackage: packageJson !== undefined,
		};
	}
	const repoTest =
		scripts.test.length > 0 && scripts.test !== policy.testCommand
			? scripts.test
			: "";
	return {
		commands: {
			test: policy.testCommand,
			lint: policy.lintCommand.length > 0 ? policy.lintCommand : scripts.lint,
			typecheck:
				policy.typecheckCommand.length > 0
					? policy.typecheckCommand
					: scripts.typecheck,
			repoTest,
		},
		invalidPackage: false,
	};
}

export function requiredSuite(commands: CheckCommands): number {
	let bits = SUITE_TEST;
	if (commands.lint.length > 0) {
		bits |= SUITE_LINT;
	}
	if (commands.typecheck.length > 0) {
		bits |= SUITE_TYPECHECK;
	}
	if (commands.repoTest.length > 0) {
		bits |= SUITE_REPO_TEST;
	}
	return bits;
}

export function evidenceDigest(
	commands: CheckCommands,
	suite: number,
): Uint8Array {
	return sha256([
		utf8(commands.test),
		Uint8Array.of(0),
		utf8(commands.lint),
		Uint8Array.of(0),
		utf8(commands.typecheck),
		Uint8Array.of(0),
		utf8(commands.repoTest),
		Uint8Array.of(0),
		Uint8Array.of(suite),
	]);
}

export function suiteOk(suite: number): boolean {
	return Number.isInteger(suite) && suite >= 0 && suite <= SUITE_MAX;
}

function emptyCommands(test: string): CheckCommands {
	return { test, lint: "", typecheck: "", repoTest: "" };
}

function readScripts(
	packageJson: string | undefined,
): { test: string; lint: string; typecheck: string } | undefined {
	if (packageJson === undefined) {
		return { test: "", lint: "", typecheck: "" };
	}
	let parsed: unknown;
	try {
		parsed = JSON.parse(packageJson);
	} catch {
		return undefined;
	}
	if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
		return undefined;
	}
	if (!Object.hasOwn(parsed, "scripts")) {
		return { test: "", lint: "", typecheck: "" };
	}
	const scripts = objectField(parsed, "scripts");
	if (scripts === undefined) {
		return undefined;
	}
	const test = readScript(scripts, "test");
	const lint = readScript(scripts, "lint");
	const typecheck = readScript(scripts, "typecheck");
	const alternate = readScript(scripts, "type-check");
	if (
		test === undefined ||
		lint === undefined ||
		typecheck === undefined ||
		alternate === undefined
	) {
		return undefined;
	}
	return {
		test,
		lint,
		typecheck: typecheck.length > 0 ? typecheck : alternate,
	};
}

function objectField(
	value: object,
	key: string,
): Record<string, unknown> | undefined {
	if (!Object.hasOwn(value, key)) {
		return undefined;
	}
	const field = (value as Record<string, unknown>)[key];
	if (typeof field !== "object" || field === null || Array.isArray(field)) {
		return undefined;
	}
	return field as Record<string, unknown>;
}

function readScript(
	scripts: Record<string, unknown>,
	name: string,
): string | undefined {
	if (!Object.hasOwn(scripts, name)) {
		return "";
	}
	const value = scripts[name];
	if (typeof value !== "string") {
		return undefined;
	}
	const command = value.trim();
	if (command.length === 0) {
		return "";
	}
	if (command.length > MAX_COMMAND_LENGTH || command.includes("\0")) {
		return undefined;
	}
	return command;
}
