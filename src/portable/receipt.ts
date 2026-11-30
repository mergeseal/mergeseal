/**
 * Metadata-only compliance receipt.
 * JSON, a Markdown summary, and the compact token. Code, diffs, prompts,
 * and claim values are rejected.
 */

import { certificateId } from "../native/cert.js";
import { forbiddenContent, forbiddenKey } from "../native/domain.js";
import { checkCertificate } from "../native/hook.js";
import { toHex } from "../v1_1/bytes.js";
import { isToken } from "../v1_1/domain.js";
import { readCompact } from "./compact.js";
import { PortableError, RECEIPT_KIND, RECEIPT_VERSION } from "./domain.js";

export type ComplianceReceipt = {
	readonly kind: typeof RECEIPT_KIND;
	readonly version: typeof RECEIPT_VERSION;
	readonly deployId: string;
	readonly token: string;
	readonly certId: string;
	readonly subject: string;
	readonly tests: {
		readonly id: string;
		readonly exitCode: 0;
		readonly atMs: string;
	};
	readonly approval: {
		readonly by: string;
		readonly atMs: string;
	};
};

export type ReceiptInput = {
	readonly deployId: string;
	readonly token: string;
	readonly tests: {
		readonly id: string;
		readonly exitCode: number;
		readonly atMs: bigint;
	};
	readonly approval: {
		readonly by: string;
		readonly atMs: bigint;
	};
};

export type AuditStage = "deploy" | "tests" | "approval" | "certificate";

export type AuditStep = {
	readonly stage: AuditStage;
	readonly id: string;
};

export function createReceipt(input: ReceiptInput): {
	readonly receipt: ComplianceReceipt;
	readonly json: string;
	readonly markdown: string;
	readonly token: string;
} {
	rejectMetadata(input);
	if (input.tests.exitCode !== 0) {
		throw new PortableError("invalid", "tests must exit 0");
	}
	const receipt = receiptOf(
		input.deployId,
		input.token,
		input.tests.id,
		input.tests.atMs,
		input.approval.by,
		input.approval.atMs,
	);
	const markdown = renderReceipt(receipt);
	rejectMetadata(receipt);
	const content = forbiddenContent(markdown);
	if (content !== undefined) {
		throw new PortableError(
			"forbidden",
			`summary contains ${content}`,
			content,
		);
	}
	return {
		receipt,
		json: `${JSON.stringify(receipt)}\n`,
		markdown,
		token: receipt.token,
	};
}

export function parseReceipt(value: unknown): ComplianceReceipt {
	rejectMetadata(value);
	if (!isRecord(value)) {
		throw new PortableError("invalid", "receipt must be an object");
	}
	assertKeys(value, [
		"kind",
		"version",
		"deployId",
		"token",
		"certId",
		"subject",
		"tests",
		"approval",
	]);
	if (value.kind !== RECEIPT_KIND || value.version !== RECEIPT_VERSION) {
		throw new PortableError("invalid", "receipt kind is not recognized");
	}
	if (!isRecord(value.tests) || !isRecord(value.approval)) {
		throw new PortableError(
			"invalid",
			"receipt tests and approval are objects",
		);
	}
	assertKeys(value.tests, ["id", "exitCode", "atMs"]);
	assertKeys(value.approval, ["by", "atMs"]);
	if (value.tests.exitCode !== 0) {
		throw new PortableError("invalid", "tests must exit 0");
	}
	const deployId = textField(value.deployId, "deployId");
	const token = textField(value.token, "token");
	const certId = textField(value.certId, "certId");
	const subject = textField(value.subject, "subject");
	const testsId = textField(value.tests.id, "tests.id");
	const testsAt = textField(value.tests.atMs, "tests.atMs");
	const approvalBy = textField(value.approval.by, "approval.by");
	const approvalAt = textField(value.approval.atMs, "approval.atMs");
	if (!isU64(testsAt) || !isU64(approvalAt)) {
		throw new PortableError("invalid", "timestamps must be decimal u64");
	}
	return receiptOf(
		deployId,
		token,
		testsId,
		BigInt(testsAt),
		approvalBy,
		BigInt(approvalAt),
		certId,
		subject,
	);
}

export function auditReceipt(
	receipt: ComplianceReceipt,
	nowMs: bigint,
	keys: ReadonlyMap<string, Uint8Array>,
): { readonly steps: readonly AuditStep[] } {
	const checked = checkCertificate(receipt.token, {
		nowMs,
		requireSeal: true,
		keys,
		lookup: { status: "offline" },
		action: "use",
	});
	if (!checked.ok || !checked.authenticated || checked.state !== "fresh") {
		throw new PortableError("invalid", "certificate did not verify");
	}
	return {
		steps: [
			{ stage: "deploy", id: receipt.deployId },
			{ stage: "tests", id: receipt.tests.id },
			{ stage: "approval", id: receipt.approval.by },
			{ stage: "certificate", id: receipt.certId },
		],
	};
}

function receiptOf(
	deployId: string,
	token: string,
	testsId: string,
	testsAtMs: bigint,
	approvalBy: string,
	approvalAtMs: bigint,
	expectedCertId?: string,
	expectedSubject?: string,
): ComplianceReceipt {
	if (!isToken(deployId) || !isToken(testsId) || !isToken(approvalBy)) {
		throw new PortableError("invalid", "receipt ids must be tokens");
	}
	const parsed = readCompact(token);
	const certId = toHex(certificateId(parsed.bytes));
	const subject = toHex(parsed.cert.subject);
	if (
		(expectedCertId !== undefined && expectedCertId !== certId) ||
		(expectedSubject !== undefined && expectedSubject !== subject)
	) {
		throw new PortableError("invalid", "receipt ids do not match the token");
	}
	if (!isHex(certId, 32) || !isHex(subject, 64)) {
		throw new PortableError("invalid", "certificate id is not hex");
	}
	return {
		kind: RECEIPT_KIND,
		version: RECEIPT_VERSION,
		deployId,
		token,
		certId,
		subject,
		tests: { id: testsId, exitCode: 0, atMs: testsAtMs.toString() },
		approval: { by: approvalBy, atMs: approvalAtMs.toString() },
	};
}

export function renderReceipt(receipt: ComplianceReceipt): string {
	return [
		"# Compliance receipt",
		"",
		`Deploy ${receipt.deployId}`,
		`Tests \`${receipt.tests.id}\` exited ${receipt.tests.exitCode} at ${receipt.tests.atMs}`,
		`Human approval by \`${receipt.approval.by}\` at ${receipt.approval.atMs}`,
		`Certificate ${receipt.certId}`,
		`Subject ${receipt.subject}`,
		"",
		"Compact token",
		"",
		receipt.token,
		"",
	].join("\n");
}

function rejectMetadata(value: unknown): void {
	if (typeof value === "string") {
		const kind = forbiddenContent(value);
		if (kind !== undefined) {
			throw new PortableError("forbidden", `receipt contains ${kind}`, kind);
		}
		return;
	}
	if (Array.isArray(value)) {
		for (const item of value) {
			rejectMetadata(item);
		}
		return;
	}
	if (!isRecord(value)) {
		return;
	}
	for (const key of Object.keys(value)) {
		const kind = forbiddenKey(key);
		if (kind !== undefined) {
			throw new PortableError("forbidden", `receipt contains ${kind}`, kind);
		}
		rejectMetadata(value[key]);
	}
}

function assertKeys(
	value: Record<string, unknown>,
	allowed: readonly string[],
): void {
	for (const key of Object.keys(value)) {
		if (!allowed.includes(key)) {
			throw new PortableError("invalid", `unknown receipt field ${key}`);
		}
	}
}

function textField(value: unknown, label: string): string {
	if (typeof value !== "string" || value.length === 0) {
		throw new PortableError("invalid", `${label} must be text`);
	}
	return value;
}

function isU64(value: string): boolean {
	return /^\d+$/u.test(value) && BigInt(value) < 2n ** 64n;
}

function isHex(value: string, chars: number): boolean {
	return value.length === chars && /^[0-9a-f]+$/u.test(value);
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}
