/**
 * Public result types for MergeSeal v1.1.
 * Wire layout is normative in spec/v1.1.md.
 */

export type ErrorCode =
	| "invalid_input"
	| "malformed"
	| "bad_signature"
	| "untrusted_issuer"
	| "attenuation"
	| "cycle"
	| "duplicate"
	| "expired"
	| "stale"
	| "revoked"
	| "timestamp_downgrade"
	| "predicate_failed"
	| "revocation_missing"
	| "replay"
	| "wrong_lane"
	| "bad_proof"
	| "proof_expired";

export class CertificateError extends Error {
	readonly code: ErrorCode;

	constructor(code: ErrorCode, message: string) {
		super(message);
		this.name = "CertificateError";
		this.code = code;
	}
}

export function assertNever(
	value: never,
	message = "unexpected variant",
): never {
	throw new CertificateError("invalid_input", `${message}: ${String(value)}`);
}

export type AgentBehavior = {
	invoke(input: string): string;
};

export type HeldOutCase = {
	id: string;
	input: string;
	expected: string;
};

export type HeldOutSuite = {
	id: string;
	cases: readonly HeldOutCase[];
};

export type ClaimValue = bigint | string | Uint8Array;

export type ClaimInput = {
	readonly predicate: string;
	readonly salt: Uint8Array;
	readonly value: ClaimValue;
};

export type ActionKind = "trade" | "cancel" | "closeout";

export type NonceLane = 0 | 1;

export type CertKind = "agent" | "delegation";

type CertCommon = {
	readonly agentPublicKey: Uint8Array;
	readonly agentId: Uint8Array;
	readonly tier: number;
	readonly capabilities: readonly string[];
	readonly products: readonly string[];
	readonly usdCap: bigint;
	readonly notionalCap: bigint;
	readonly freshUntilMs: bigint;
	readonly expiresAtMs: bigint;
	readonly configDriftHash: Uint8Array;
	readonly ownerBinding: Uint8Array;
	readonly claimsRoot: Uint8Array;
	readonly behaviorScoreBps: number;
	readonly certId: Uint8Array;
	readonly signature: Uint8Array;
	readonly body: Uint8Array;
};

export type AgentCertView = CertCommon & {
	readonly kind: "agent";
	readonly issuerId: string;
	readonly issuerKeyId: string;
	readonly issuedAtMs: bigint;
};

export type DelegationCertView = CertCommon & {
	readonly kind: "delegation";
	readonly parentCertId: Uint8Array;
};

export type CertView = AgentCertView | DelegationCertView;

export type IssuerKey = {
	readonly kid: string;
	readonly publicKey: Uint8Array;
};

export type IssuerKeyset = {
	readonly issuerId: string;
	readonly keys: readonly IssuerKey[];
};

export type KeyPair = {
	readonly publicKey: string;
	readonly privateKey: string;
	readonly publicKeyBytes: Uint8Array;
};

export type Meet = {
	readonly swarmId: Uint8Array;
	readonly agentId: Uint8Array;
	readonly agentPublicKey: Uint8Array;
	readonly certId: Uint8Array;
	readonly certIds: readonly Uint8Array[];
	readonly tier: number;
	readonly capabilities: readonly string[];
	readonly products: readonly string[];
	readonly usdCap: bigint;
	readonly notionalCap: bigint;
	readonly freshUntilMs: bigint;
	readonly expiresAtMs: bigint;
	readonly issuedAtMs: bigint;
	readonly behaviorScoreBps: number;
	readonly hops: number;
};

export type FreshnessState = "fresh" | "stale" | "expired" | "revoked";

export type RejectReason =
	| "malformed"
	| "bad_signature"
	| "untrusted_issuer"
	| "attenuation"
	| "cycle"
	| "duplicate"
	| "timestamp_downgrade"
	| "predicate_failed"
	| "revocation_missing";

export type VerifyResult = {
	readonly ok: boolean;
	readonly state: FreshnessState | "rejected";
	readonly reason?: RejectReason | FreshnessState;
	readonly meet?: Meet;
};

export type MerkleStep =
	| { readonly kind: "carry" }
	| {
			readonly kind: "sibling";
			readonly side: 0 | 1;
			readonly hash: Uint8Array;
	  };

export type ProofNode = {
	readonly index: number;
	readonly certId: Uint8Array;
	readonly steps: readonly MerkleStep[];
};

export type NonInclusionProof = {
	readonly leafCount: number;
	readonly pred?: ProofNode;
	readonly succ?: ProofNode;
};

export type ClaimProof = {
	readonly leafCount: number;
	readonly index: number;
	readonly steps: readonly MerkleStep[];
};

export type ClaimCheck = {
	readonly predicate: string;
	readonly salt: Uint8Array;
	readonly value: ClaimValue;
	readonly proof: ClaimProof;
};

export type RevocationSnapshot = {
	readonly issuerId: string;
	readonly issuerKeyId: string;
	readonly epochMs: bigint;
	readonly leafCount: number;
	readonly root: Uint8Array;
	readonly signature: Uint8Array;
};

export type Staple = {
	readonly snapshot: RevocationSnapshot;
	readonly proofs: readonly NonInclusionProof[];
};

export type EncodingFailure =
	| "bad_length"
	| "non_canonical"
	| "not_on_curve"
	| "small_order";
