/**
 * Client hook. Local verification stands alone. When a registry is configured,
 * lookup supplies revocation and the freshness pin. --warn-only falls back to
 * the local check if that lookup cannot be reached. --fail-closed makes
 * enforcing mode fail closed.
 */

import { bytesEqual, toHex } from "../v1_1/bytes.js";
import {
	type NativeCert,
	parseNativeToken,
	sealCoversTrust,
	sealsVerify,
} from "./cert.js";
import {
	assertNever,
	UNDO_REVOKED,
	UNDO_SUPERSEDED,
	UNDO_WITHDRAWN,
} from "./domain.js";
import type { StatusRow } from "./registry.js";

export type NativeState =
	| "fresh"
	| "stale"
	| "expired"
	| "revoked"
	| "superseded"
	| "withdrawn"
	| "downgraded"
	| "untrusted"
	| "rejected";

export type CheckAction = "use" | "cancel" | "closeout";

export type LookupAnswer =
	| { readonly status: "offline" }
	| { readonly status: "unreachable" }
	| { readonly status: "miss" }
	| { readonly status: "invalid" }
	| { readonly status: "hit"; readonly row: StatusRow };

export type AsOf = "issuance";

export function freshnessClock(
	asOf: AsOf | undefined,
	nowMs: bigint,
	issuedAtMs: bigint,
): bigint {
	switch (asOf) {
		case undefined:
			return nowMs;
		case "issuance":
			return issuedAtMs;
		default:
			return assertNever(asOf);
	}
}

export type CheckOptions = {
	readonly nowMs: bigint;
	readonly asOf?: AsOf;
	readonly lookup?: LookupAnswer;
	readonly warnOnly?: boolean;
	readonly failClosed?: boolean;
	readonly requireSeal?: boolean;
	readonly keys?: ReadonlyMap<string, Uint8Array>;
	readonly pinMs?: bigint;
	readonly undoPinMs?: bigint;
	readonly action?: CheckAction;
};

export type CheckResult = {
	readonly ok: boolean;
	readonly parsed: boolean;
	readonly authenticated: boolean;
	readonly state: NativeState;
	readonly blocks: boolean;
	readonly registry: LookupAnswer["status"];
	readonly synced: boolean;
	readonly network: boolean;
	readonly reason?: string;
	readonly warning?: "registry_unreachable";
	readonly bytes?: number;
	readonly id?: string;
	readonly pinMs?: bigint;
	readonly undoPinMs?: bigint;
};

export function checkCertificate(
	token: string,
	options: CheckOptions,
): CheckResult {
	const parsed = parseNativeToken(token);
	const action = options.action ?? "use";
	const lookup = options.lookup ?? { status: "offline" };
	if (parsed === undefined) {
		return finish({
			parsed: false,
			authenticated: false,
			state: "rejected",
			reason: "malformed",
			action,
			lookup,
			warning: false,
			synced: false,
		});
	}
	const keys = options.keys ?? new Map<string, Uint8Array>();
	const local = localVerdict(parsed.cert, keys, options);
	if (local.state === "rejected") {
		return finish({
			parsed: true,
			authenticated: false,
			state: "rejected",
			...(local.reason === undefined ? {} : { reason: local.reason }),
			action,
			lookup,
			warning: lookup.status === "unreachable",
			synced: lookup.status === "hit" || lookup.status === "miss",
			bytes: parsed.bytes.length,
			id: toHex(parsed.id),
		});
	}
	return applyLookup(
		parsed.cert,
		parsed.bytes.length,
		parsed.id,
		local,
		options,
	);
}

function applyLookup(
	cert: NativeCert,
	bytes: number,
	id: Uint8Array,
	local: Verdict,
	options: CheckOptions,
): CheckResult {
	const action = options.action ?? "use";
	const lookup = options.lookup ?? { status: "offline" };
	const base: {
		readonly parsed: true;
		readonly authenticated: boolean;
		readonly action: CheckAction;
		readonly bytes: number;
		readonly id: string;
	} = {
		parsed: true,
		authenticated: local.authenticated,
		action,
		bytes,
		id: toHex(id),
	};
	switch (lookup.status) {
		case "offline":
			return finish({
				...base,
				state: local.state,
				...(local.reason === undefined ? {} : { reason: local.reason }),
				lookup,
				warning: false,
				synced: false,
				...(options.pinMs === undefined ? {} : { pinMs: options.pinMs }),
				...(options.undoPinMs === undefined
					? {}
					: { undoPinMs: options.undoPinMs }),
			});
		case "unreachable":
			if (options.warnOnly === true || options.failClosed !== true) {
				return finish({
					...base,
					state: local.state,
					...(local.reason === undefined ? {} : { reason: local.reason }),
					lookup,
					warning: true,
					synced: false,
				});
			}
			return finish({
				...base,
				state: "rejected",
				reason: "registry_unreachable",
				lookup,
				warning: true,
				synced: false,
			});
		case "invalid":
			return finish({
				...base,
				state: "rejected",
				reason: "registry_invalid",
				lookup,
				warning: false,
				synced: false,
			});
		case "miss":
			return finish({
				...base,
				state: local.state,
				...(local.reason === undefined ? {} : { reason: local.reason }),
				lookup,
				warning: false,
				synced: true,
				...(options.pinMs === undefined ? {} : { pinMs: options.pinMs }),
				...(options.undoPinMs === undefined
					? {}
					: { undoPinMs: options.undoPinMs }),
			});
		case "hit":
			return finish(applyHit(cert, local, lookup.row, options, base));
		default: {
			const _exhaustive: never = lookup;
			return assertNever(_exhaustive);
		}
	}
}

type Verdict = {
	readonly state: NativeState;
	readonly reason?: string;
	readonly authenticated: boolean;
};

function applyHit(
	cert: NativeCert,
	local: Verdict,
	row: StatusRow,
	options: CheckOptions,
	base: {
		readonly parsed: true;
		readonly authenticated: boolean;
		readonly action: CheckAction;
		readonly bytes: number;
		readonly id: string;
	},
): FinishInput {
	if (
		!bytesEqual(row.subject, cert.subject) ||
		row.issuedAtMs !== cert.core.issuedAtMs ||
		toHex(row.id) !== base.id
	) {
		return {
			...base,
			state: "rejected",
			reason: "registry_conflict",
			lookup: { status: "hit", row },
			warning: false,
			synced: true,
		};
	}
	const undoPin = maxPin(options.undoPinMs, row.undo?.atMs);
	const pin = maxPin(options.pinMs, row.freshnessPinMs);
	let state = local.state;
	let reason = local.reason;
	if (row.undo !== undefined && row.undo.atMs >= cert.core.issuedAtMs) {
		state = stateOfReason(row.undo.reason);
		reason = "registry_undo";
	} else if (undoPin !== undefined && undoPin > cert.core.issuedAtMs) {
		state = "revoked";
		reason = "pinned_undo";
	}
	if (state === "fresh" && pin !== undefined && pin > cert.core.issuedAtMs) {
		state = "downgraded";
		reason = "freshness_pin";
	}
	let authenticated = local.authenticated;
	if (options.requireSeal === true) {
		const trusted = new Set(row.trustedKeyIds.map((key) => toHex(key)));
		const listed =
			cert.seals.length > 0 &&
			cert.seals.every((seal) => trusted.has(toHex(seal.kid))) &&
			sealCoversTrust(cert);
		authenticated = authenticated && listed;
		if (state === "fresh" && !authenticated) {
			state = "untrusted";
			reason = "seal_required";
		}
	}
	return {
		...base,
		authenticated,
		state,
		...(reason === undefined ? {} : { reason }),
		lookup: { status: "hit", row },
		warning: false,
		synced: true,
		...(pin === undefined ? {} : { pinMs: pin }),
		...(undoPin === undefined ? {} : { undoPinMs: undoPin }),
	};
}

function localVerdict(
	cert: NativeCert,
	keys: ReadonlyMap<string, Uint8Array>,
	options: CheckOptions,
): Verdict {
	if (cert.seals.length > 0 && !sealsVerify(cert, keys)) {
		const unknown = cert.seals.some((seal) => !keys.has(toHex(seal.kid)));
		return {
			state: "rejected",
			reason: unknown ? "unknown_key" : "bad_signature",
			authenticated: false,
		};
	}
	const authenticated = sealsVerify(cert, keys) && sealCoversTrust(cert);
	let state: NativeState = "fresh";
	let reason: string | undefined;
	const clock = freshnessClock(
		options.asOf,
		options.nowMs,
		cert.core.issuedAtMs,
	);
	if (clock >= cert.core.expiresAtMs) {
		state = "expired";
	} else if (clock >= cert.core.freshUntilMs) {
		state = "stale";
	} else if (
		options.undoPinMs !== undefined &&
		options.undoPinMs > cert.core.issuedAtMs
	) {
		state = "revoked";
		reason = "pinned_undo";
	} else if (
		options.pinMs !== undefined &&
		options.pinMs > cert.core.issuedAtMs
	) {
		state = "downgraded";
		reason = "freshness_pin";
	}
	if (
		state === "fresh" &&
		options.requireSeal === true &&
		(!authenticated || !sealCoversTrust(cert))
	) {
		state = "untrusted";
		reason = "seal_required";
	}
	return {
		state,
		authenticated,
		...(reason === undefined ? {} : { reason }),
	};
}

function stateOfReason(reason: 1 | 2 | 3): NativeState {
	switch (reason) {
		case UNDO_REVOKED:
			return "revoked";
		case UNDO_SUPERSEDED:
			return "superseded";
		case UNDO_WITHDRAWN:
			return "withdrawn";
		default:
			return assertNever(reason);
	}
}

function blocks(
	state: NativeState,
	action: CheckAction,
	reason: string | undefined,
): boolean {
	if (state === "fresh") {
		return false;
	}
	switch (action) {
		case "use":
			return true;
		case "cancel":
		case "closeout":
			if (reason === "registry_unreachable") {
				return false;
			}
			return closeoutBlocked(state);
		default:
			return assertNever(action);
	}
}

function closeoutBlocked(state: NativeState): boolean {
	switch (state) {
		case "fresh":
		case "stale":
		case "expired":
		case "revoked":
		case "superseded":
		case "withdrawn":
			return false;
		case "downgraded":
		case "untrusted":
		case "rejected":
			return true;
		default:
			return assertNever(state);
	}
}

type FinishInput = {
	readonly parsed: boolean;
	readonly authenticated: boolean;
	readonly state: NativeState;
	readonly reason?: string;
	readonly action: CheckAction;
	readonly lookup: LookupAnswer;
	readonly warning: boolean;
	readonly synced: boolean;
	readonly bytes?: number;
	readonly id?: string;
	readonly pinMs?: bigint;
	readonly undoPinMs?: bigint;
};

function finish(input: FinishInput): CheckResult {
	const blocked = blocks(input.state, input.action, input.reason);
	return {
		ok: !blocked,
		parsed: input.parsed,
		authenticated: input.authenticated,
		state: input.state,
		blocks: blocked,
		registry: input.lookup.status,
		synced: input.synced,
		network: input.lookup.status !== "offline",
		...(input.reason === undefined ? {} : { reason: input.reason }),
		...(input.warning ? { warning: "registry_unreachable" as const } : {}),
		...(input.bytes === undefined ? {} : { bytes: input.bytes }),
		...(input.id === undefined ? {} : { id: input.id }),
		...(input.pinMs === undefined ? {} : { pinMs: input.pinMs }),
		...(input.undoPinMs === undefined ? {} : { undoPinMs: input.undoPinMs }),
	};
}

function maxPin(
	left: bigint | undefined,
	right: bigint | undefined,
): bigint | undefined {
	if (left === undefined) {
		return right;
	}
	if (right === undefined) {
		return left;
	}
	return left > right ? left : right;
}
