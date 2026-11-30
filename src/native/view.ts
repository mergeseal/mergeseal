/**
 * Read-only multi-stack view. Off unless the caller opts in.
 * A tier is derived from freshness at read time and is never stored.
 */

import { isToken } from "../v1_1/domain.js";
import {
	assertNever,
	MAX_DERIVED_TIER,
	MULTI_STACK_VIEW_DEFAULT,
	NativeError,
} from "./domain.js";
import type { Registry } from "./registry.js";

export type Decay = "one-step" | "per-window";
export type OptedOut = "unrated" | "omit";

export type DerivedTier =
	| { readonly kind: "unrated" }
	| {
			readonly kind: "tier";
			readonly tier: number;
			readonly basis: "freshness";
	  };

export type StackReading = {
	readonly stackId: string;
	readonly tier: DerivedTier;
	readonly suiteId?: string;
	readonly testedAtMs?: bigint;
};

export type MultiStackView =
	| { readonly enabled: false }
	| {
			readonly enabled: true;
			readonly stacks: readonly StackReading[];
			readonly worst: DerivedTier;
	  };

export type ViewOptions = {
	readonly enabled?: boolean;
	readonly nowMs: bigint;
	readonly windowMs: bigint;
	readonly decay?: Decay;
	readonly stacks: readonly string[];
	readonly optedOut?: OptedOut;
};

export function readMultiStackView(
	registry: Registry,
	subject: Uint8Array,
	options: ViewOptions,
): MultiStackView {
	if (options.enabled !== true) {
		return { enabled: false };
	}
	const decay = options.decay ?? "one-step";
	const optedOut = options.optedOut ?? "unrated";
	const opted = new Set(registry.optInOf(subject));
	const suites = new Map(
		registry.readSuites(subject).map((row) => [row.stackId, row]),
	);
	const stacks: StackReading[] = [];
	const seen = new Set<string>();
	for (const stackId of options.stacks) {
		if (seen.has(stackId)) {
			continue;
		}
		seen.add(stackId);
		if (!isToken(stackId)) {
			throw new NativeError("invalid", "stack id must be a token");
		}
		if (!opted.has(stackId)) {
			switch (optedOut) {
				case "omit":
					continue;
				case "unrated":
					stacks.push({ stackId, tier: { kind: "unrated" } });
					continue;
				default:
					return assertNever(optedOut);
			}
		}
		const row = suites.get(stackId);
		if (row === undefined) {
			stacks.push({ stackId, tier: { kind: "unrated" } });
			continue;
		}
		stacks.push({
			stackId,
			suiteId: row.suiteId,
			testedAtMs: row.testedAtMs,
			tier: deriveTier(row.testedAtMs, options.nowMs, options.windowMs, decay),
		});
	}
	return {
		enabled: true,
		stacks,
		worst: worstFresh(stacks.map((stack) => stack.tier)),
	};
}

export function deriveTier(
	testedAtMs: bigint,
	nowMs: bigint,
	windowMs: bigint,
	decay: Decay = "one-step",
): DerivedTier {
	if (windowMs <= 0n || nowMs < testedAtMs) {
		return { kind: "unrated" };
	}
	const elapsed = nowMs - testedAtMs;
	switch (decay) {
		case "one-step":
			if (elapsed < windowMs) {
				return { kind: "tier", tier: 1, basis: "freshness" };
			}
			return { kind: "unrated" };
		case "per-window": {
			const steps = elapsed / windowMs;
			if (steps >= BigInt(MAX_DERIVED_TIER)) {
				return { kind: "unrated" };
			}
			return {
				kind: "tier",
				tier: MAX_DERIVED_TIER - Number(steps),
				basis: "freshness",
			};
		}
		default:
			return assertNever(decay);
	}
}

export function multiStackViewDefault(): boolean {
	return MULTI_STACK_VIEW_DEFAULT;
}

function worstFresh(tiers: readonly DerivedTier[]): DerivedTier {
	let worst: number | undefined;
	for (const tier of tiers) {
		if (tier.kind !== "tier") {
			continue;
		}
		if (worst === undefined || tier.tier < worst) {
			worst = tier.tier;
		}
	}
	if (worst === undefined) {
		return { kind: "unrated" };
	}
	return { kind: "tier", tier: worst, basis: "freshness" };
}
