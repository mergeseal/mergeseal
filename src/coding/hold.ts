/**
 * Optional review-queue hold. An uncertified pull request is labeled
 * and drafted until a valid receipt is attached. Reviewers are not requested.
 * The plan carries no diff, source, or prompt.
 *
 * The same plan names one human-readable status label from the offline
 * checks. Verification does not leave the machine.
 */

import { CHECKS, type CheckName } from "./domain.js";

export const HOLD_LABEL = "agent-cert:hold";
export const DRAFTED_LABEL = "agent-cert:drafted";

export const SEALED_LABEL = "sealed: tests ran, no test files modified";
export const TESTS_TOUCHED_LABEL = "unsealed / tests touched";
export const UNSEALED_LABEL = "unsealed";

export const SEALED_COLOR = "#1F6F50";
export const TESTS_TOUCHED_COLOR = "#A86A14";
export const UNSEALED_COLOR = "#B83A2D";

const WARNING_LABELS = [TESTS_TOUCHED_LABEL, UNSEALED_LABEL] as const;

export type StatusLabel = {
	readonly name: string;
	readonly color: string;
	readonly description: string;
};

export type ReviewPlan = {
	readonly hold: boolean;
	readonly label: typeof HOLD_LABEL;
	readonly draft: boolean;
	readonly requestReview: boolean;
	readonly add: readonly StatusLabel[];
	readonly remove: readonly string[];
};

export type HoldAction = {
	readonly hold: boolean;
	readonly label: typeof HOLD_LABEL;
	readonly draftedLabel: typeof DRAFTED_LABEL;
	readonly markDraft: boolean;
	readonly markReady: boolean;
	readonly requestReview: boolean;
};

export type HoldDecision = "hold" | "release" | "unchanged";

export type GateSnapshot = {
	readonly ok?: unknown;
	readonly checks?: unknown;
};

const SEALED_STATUS: StatusLabel = {
	name: SEALED_LABEL,
	color: SEALED_COLOR,
	description: "Tests ran and no test files were modified",
};

const TESTS_TOUCHED_STATUS: StatusLabel = {
	name: TESTS_TOUCHED_LABEL,
	color: TESTS_TOUCHED_COLOR,
	description: "Test files were modified",
};

const UNSEALED_STATUS: StatusLabel = {
	name: UNSEALED_LABEL,
	color: UNSEALED_COLOR,
	description: "The coding certificate check did not pass",
};

type StatusKind = "sealed" | "tests-touched" | "unsealed";

type LabelEdit = {
	readonly add: readonly StatusLabel[];
	readonly remove: readonly string[];
};

export function holdDecision(text: string): HoldDecision {
	let parsed: unknown;
	try {
		parsed = JSON.parse(text);
	} catch {
		return "unchanged";
	}
	if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
		return "unchanged";
	}
	const plan = parsed as {
		hold?: unknown;
		label?: unknown;
		requestReview?: unknown;
	};
	if (typeof plan.label !== "string" || plan.label.length === 0) {
		return "unchanged";
	}
	if (plan.hold === true) {
		if (plan.requestReview !== false) {
			return "unchanged";
		}
		return "hold";
	}
	if (plan.hold === false) {
		return "release";
	}
	return "unchanged";
}

export function reviewQueuePlan(input: boolean | GateSnapshot): ReviewPlan {
	if (typeof input === "boolean") {
		return queue(input, input ? labelsFor("sealed") : labelsFor("unsealed"));
	}
	const verified = input.ok === true;
	return queue(verified, labelsFor(statusKind(input)));
}

export function reviewHoldAction(input: {
	readonly certified: boolean;
	readonly alreadyDraft: boolean;
	readonly draftedByUs: boolean;
}): HoldAction {
	if (!input.certified) {
		return {
			hold: true,
			label: HOLD_LABEL,
			draftedLabel: DRAFTED_LABEL,
			markDraft: !input.alreadyDraft,
			markReady: false,
			requestReview: false,
		};
	}
	return {
		hold: false,
		label: HOLD_LABEL,
		draftedLabel: DRAFTED_LABEL,
		markDraft: false,
		markReady: input.draftedByUs,
		requestReview: true,
	};
}

/**
 * Tab-separated label edits for the action. Removals come first.
 * A present-label list drops removals for labels that are not on the pull request.
 * Lines are `remove <name>` or `add <name> <color> <description>`.
 */
export function formatLabelEdits(text: string, presentText?: string): string {
	let parsed: unknown;
	try {
		parsed = JSON.parse(text);
	} catch {
		return "";
	}
	if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
		return "";
	}
	const plan = parsed as { add?: unknown; remove?: unknown };
	const present =
		presentText === undefined ? undefined : presentNames(presentText);
	const lines: string[] = [];
	if (Array.isArray(plan.remove)) {
		for (const item of plan.remove) {
			if (!isLabelName(item)) {
				continue;
			}
			if (present !== undefined && !present.has(item)) {
				continue;
			}
			lines.push(`remove\t${item}`);
		}
	}
	if (Array.isArray(plan.add)) {
		for (const item of plan.add) {
			const line = addLine(item);
			if (line !== undefined) {
				lines.push(line);
			}
		}
	}
	return lines.length === 0 ? "" : `${lines.join("\n")}\n`;
}

/**
 * One URL path segment. Commas, spaces, colons, and slashes stay inside the name.
 */
export function encodeLabelName(name: string): string {
	return encodeURIComponent(name);
}

/** POST /repos/{owner}/{repo}/issues/{issue}/labels. The name is one array element. */
export function labelAttachBody(name: string): string {
	return JSON.stringify({ labels: [name] });
}

/** POST /repos/{owner}/{repo}/labels. */
export function labelCreateBody(
	name: string,
	color: string,
	description: string,
): string {
	return JSON.stringify({
		name,
		color: labelColor(color),
		description,
	});
}

/** PATCH /repos/{owner}/{repo}/labels/{name}. The name stays in the path. */
export function labelUpdateBody(color: string, description: string): string {
	return JSON.stringify({
		color: labelColor(color),
		description,
	});
}

function labelColor(color: string): string {
	return color.replace(/^#/, "").toUpperCase();
}

function queue(ok: boolean, labels: LabelEdit): ReviewPlan {
	if (ok) {
		return {
			hold: false,
			label: HOLD_LABEL,
			draft: false,
			requestReview: true,
			add: labels.add,
			remove: labels.remove,
		};
	}
	return {
		hold: true,
		label: HOLD_LABEL,
		draft: true,
		requestReview: false,
		add: labels.add,
		remove: labels.remove,
	};
}

function statusKind(snapshot: GateSnapshot): StatusKind {
	const testfiles = checkMark(snapshot.checks, "testfiles");
	if (testfiles === "fail") {
		return "tests-touched";
	}
	const tests = checkMark(snapshot.checks, "tests");
	if (
		snapshot.ok === true &&
		tests === "pass" &&
		testfiles === "pass" &&
		allPassed(snapshot.checks)
	) {
		return "sealed";
	}
	return "unsealed";
}

function labelsFor(kind: StatusKind): LabelEdit {
	switch (kind) {
		case "sealed":
			return {
				add: [SEALED_STATUS],
				remove: [...WARNING_LABELS],
			};
		case "tests-touched":
			return {
				add: [TESTS_TOUCHED_STATUS],
				remove: [SEALED_LABEL, UNSEALED_LABEL],
			};
		case "unsealed":
			return {
				add: [UNSEALED_STATUS],
				remove: [SEALED_LABEL, TESTS_TOUCHED_LABEL],
			};
		default: {
			const _exhaustive: never = kind;
			return _exhaustive;
		}
	}
}

function checkMark(
	checks: unknown,
	name: CheckName,
): "pass" | "fail" | undefined {
	if (!isRecord(checks)) {
		return undefined;
	}
	const mark = checks[name];
	if (mark === "pass" || mark === "fail") {
		return mark;
	}
	return undefined;
}

function allPassed(checks: unknown): boolean {
	if (!isRecord(checks)) {
		return false;
	}
	for (const name of CHECKS) {
		if (checks[name] !== "pass") {
			return false;
		}
	}
	return true;
}

function presentNames(text: string): Set<string> {
	const names = new Set<string>();
	for (const name of text.split("\n")) {
		if (name.length > 0) {
			names.add(name);
		}
	}
	return names;
}

function addLine(value: unknown): string | undefined {
	if (!isRecord(value)) {
		return undefined;
	}
	const { name, color, description } = value;
	if (!isLabelName(name) || typeof color !== "string") {
		return undefined;
	}
	const hex = color.replace(/^#/, "").toUpperCase();
	if (!/^[0-9A-F]{6}$/.test(hex)) {
		return undefined;
	}
	const detail =
		typeof description === "string"
			? description
					.replaceAll("\t", " ")
					.replaceAll("\n", " ")
					.replaceAll("\r", " ")
			: "";
	return `add\t${name}\t${hex}\t${detail}`;
}

function isLabelName(value: unknown): value is string {
	return (
		typeof value === "string" &&
		value.length > 0 &&
		!value.includes("\t") &&
		!value.includes("\n") &&
		!value.includes("\r")
	);
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}
