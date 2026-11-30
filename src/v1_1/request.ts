/**
 * Drop-in request verifier.
 * Stale, expired, revoked, and missing certificates do not block
 * cancels or strictly risk-reducing closeouts.
 */

import {
	type NonceStore,
	type ProofFailure,
	verifyActionProof,
} from "./pop.js";
import type { ActionKind, Meet, NonceLane, VerifyResult } from "./types.js";
import { type VerifyOptions, verifyCertificate } from "./verify.js";

export type RequestState = VerifyResult["state"] | "missing";

export type AgentDecision = {
	readonly allow: boolean;
	readonly state: RequestState;
	readonly reason?: string;
	readonly blockedByCert: boolean;
	readonly proofOk: boolean;
	readonly meet?: Meet;
};

export type RequestOptions = VerifyOptions & {
	readonly blockHeight?: bigint | number;
	readonly expectedChainId?: bigint | number;
	readonly expectedVenueId?: string;
	readonly nonceStore?: NonceStore;
};

export type AgentRequest = {
	readonly certificate?: string;
	readonly proof?: string;
	readonly actionKind?: ActionKind;
};

const RISK_REDUCING = new Set<ActionKind>(["cancel", "closeout"]);
const NON_BLOCKING = new Set<RequestState>([
	"stale",
	"expired",
	"revoked",
	"missing",
]);

export function certBlocksAction(
	state: RequestState,
	actionKind: ActionKind,
): boolean {
	if (state === "fresh") {
		return false;
	}
	if (RISK_REDUCING.has(actionKind) && NON_BLOCKING.has(state)) {
		return false;
	}
	return true;
}

export function verifyAgentRequest(
	request: AgentRequest,
	options: RequestOptions,
): AgentDecision {
	if (request.actionKind === undefined) {
		return {
			allow: false,
			state: "rejected",
			reason: "malformed",
			blockedByCert: false,
			proofOk: false,
		};
	}
	const actionKind = request.actionKind;
	if (request.certificate === undefined) {
		return finish(
			actionKind,
			"missing",
			undefined,
			false,
			undefined,
			undefined,
		);
	}
	const verified = verifyCertificate(request.certificate, options);
	const proof = checkProof(request.proof, verified.meet, actionKind, options);
	const decision = finish(
		actionKind,
		verified.state,
		verified.reason,
		proof.ok,
		proof.ok ? undefined : proof.reason,
		verified.meet,
	);
	if (decision.allow && proof.ok) {
		options.nonceStore?.add(proof.certId, proof.nonceLane, proof.nonce);
	}
	return decision;
}

function finish(
	actionKind: ActionKind,
	state: RequestState,
	certReason: string | undefined,
	proofOk: boolean,
	proofReason: ProofFailure | undefined,
	meet: Meet | undefined,
): AgentDecision {
	const blockedByCert = certBlocksAction(state, actionKind);
	const bypass = !blockedByCert && state !== "fresh" && NON_BLOCKING.has(state);
	let allow = proofOk;
	if (blockedByCert) {
		allow = false;
	} else if (bypass) {
		allow = true;
	}
	const reason = reasonOf(state, certReason, proofOk, proofReason);
	return {
		allow,
		state,
		...(reason === undefined ? {} : { reason }),
		blockedByCert,
		proofOk,
		...(meet === undefined ? {} : { meet }),
	};
}

function reasonOf(
	state: RequestState,
	certReason: string | undefined,
	proofOk: boolean,
	proofReason: ProofFailure | undefined,
): string | undefined {
	if (state === "fresh" && !proofOk) {
		return proofReason ?? "bad_proof";
	}
	return certReason;
}

type CheckedProof =
	| {
			readonly ok: true;
			readonly certId: Uint8Array;
			readonly nonceLane: NonceLane;
			readonly nonce: bigint;
	  }
	| { readonly ok: false; readonly reason: ProofFailure };

function checkProof(
	proof: string | undefined,
	meet: Meet | undefined,
	actionKind: ActionKind,
	options: RequestOptions,
): CheckedProof {
	if (proof === undefined || meet === undefined) {
		return { ok: false, reason: "bad_proof" };
	}
	const verified = verifyActionProof(proof, {
		publicKey: meet.agentPublicKey,
		certId: meet.certId,
		commitNonce: false,
		...(options.blockHeight === undefined
			? {}
			: { blockHeight: options.blockHeight }),
		...(options.expectedChainId === undefined
			? {}
			: { expectedChainId: options.expectedChainId }),
		...(options.expectedVenueId === undefined
			? {}
			: { expectedVenueId: options.expectedVenueId }),
		...(options.nonceStore === undefined
			? {}
			: { nonceStore: options.nonceStore }),
	});
	if (!verified.ok) {
		return verified;
	}
	if (verified.actionKind !== actionKind) {
		return { ok: false, reason: "bad_proof" };
	}
	return {
		ok: true,
		certId: verified.certId,
		nonceLane: verified.nonceLane,
		nonce: verified.nonce,
	};
}

export type HeaderMap = Record<string, string | string[] | undefined>;

export type NodeLikeRequest = {
	headers: HeaderMap;
	agentCertificate?: AgentDecision;
};

export type NodeLikeResponse = {
	statusCode: number;
	setHeader(name: string, value: string): void;
	end(body?: string): void;
};

export type McpLikeRequest = {
	headers?: HeaderMap;
	params?: { _meta?: Record<string, unknown> };
	agentCertificate?: AgentDecision;
};

export function createHttpMiddleware(options: RequestOptions) {
	return (
		req: NodeLikeRequest,
		res: NodeLikeResponse,
		next: (error?: unknown) => void,
	): void => {
		const decision = decisionFromHeaders(req.headers, undefined, options);
		req.agentCertificate = decision;
		if (decision.allow) {
			next();
			return;
		}
		res.statusCode = 403;
		res.setHeader("content-type", "application/json");
		res.end(
			JSON.stringify({
				allow: false,
				state: decision.state,
				reason: decision.reason ?? "denied",
			}),
		);
	};
}

export function createMcpMiddleware(options: RequestOptions) {
	return (
		request: McpLikeRequest,
		next?: (error?: AgentDecision) => void,
	): AgentDecision => {
		const decision = decisionFromHeaders(
			request.headers ?? {},
			request.params?._meta,
			options,
		);
		request.agentCertificate = decision;
		if (next !== undefined) {
			if (decision.allow) {
				next();
			} else {
				next(decision);
			}
		}
		return decision;
	};
}

export function readHeader(
	headers: HeaderMap,
	name: string,
): string | undefined {
	const target = name.toLowerCase();
	for (const [key, value] of Object.entries(headers)) {
		if (key.toLowerCase() !== target) {
			continue;
		}
		if (Array.isArray(value)) {
			return value[0];
		}
		return value;
	}
	return undefined;
}

function decisionFromHeaders(
	headers: HeaderMap,
	meta: Record<string, unknown> | undefined,
	options: RequestOptions,
): AgentDecision {
	const certificate = headerOrMeta(headers, meta, "agent-certificate");
	const proof = headerOrMeta(headers, meta, "agent-proof");
	const actionKind = parseAction(headerOrMeta(headers, meta, "agent-action"));
	return verifyAgentRequest(
		{
			...(certificate === undefined ? {} : { certificate }),
			...(proof === undefined ? {} : { proof }),
			...(actionKind === undefined ? {} : { actionKind }),
		},
		options,
	);
}

function headerOrMeta(
	headers: HeaderMap,
	meta: Record<string, unknown> | undefined,
	name: string,
): string | undefined {
	const header = readHeader(headers, name);
	if (header !== undefined) {
		return header;
	}
	const value = meta?.[name];
	return typeof value === "string" ? value : undefined;
}

function parseAction(value: string | undefined): ActionKind | undefined {
	if (value === "trade" || value === "cancel" || value === "closeout") {
		return value;
	}
	return undefined;
}
