/**
 * Portable certificates: git trailer, host shims, header guard, and receipt.
 * v1, v1.1, the coding gate, and the native registry are unchanged.
 *
 * Copyright 2026 MergeSeal
 * MergeSeal <team@mergeseal.dev>
 */

export type {
	DsseEnvelope,
	DsseSignature,
	DsseSigner,
	DsseVerifier,
	InTotoStatement,
	VerifiedReceipt,
} from "../intoto.js";
export {
	DSSE_PAYLOAD_TYPE,
	dssePreAuthEncoding,
	IN_TOTO_STATEMENT_TYPE,
	MERGESEAL_PREDICATE_TYPE,
	signDsseEnvelope,
	toInTotoStatement,
	verifyDsseEnvelope,
} from "../intoto.js";
export type {
	CommitInput,
	Trust,
	VerifyCode,
	VerifyMode,
	VerifyResult,
} from "./commit.js";
export { verifyCommit } from "./commit.js";
export { readCompact } from "./compact.js";
export type { AgentHost } from "./domain.js";
export {
	PortableError,
	PortableUsageError,
	RECEIPT_KIND,
	TRAILER_KEY,
} from "./domain.js";
export type { EmittedCertificate, RunClock } from "./hook.js";
export {
	emitCertificate,
	fromClaudeCode,
	fromCli,
	fromCodex,
	fromCursor,
	fromWindsurf,
	normalizedSubject,
} from "./hook.js";
export type {
	GuardedCall,
	GuardKind,
	GuardOptions,
	GuardResult,
} from "./http.js";
export { guardCall, handleGuarded } from "./http.js";
export type {
	AuditStage,
	AuditStep,
	ComplianceReceipt,
	ReceiptInput,
} from "./receipt.js";
export { auditReceipt, createReceipt, parseReceipt } from "./receipt.js";
export type { CiTarget } from "./snippets.js";
export { CI_SNIPPETS, CI_TARGETS } from "./snippets.js";
export {
	applyAgentCertificate,
	readAgentCertificate,
	readCommitCertificate,
} from "./trailer.js";
