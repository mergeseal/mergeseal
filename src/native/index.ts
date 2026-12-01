/**
 * Native certificate format, status registry, and multi-stack view.
 * v1 and v1.1 exports are unchanged.
 */

export type {
	IssuedNative,
	IssueInput,
	NativeCert,
	NativeCore,
	NativeSeal,
	NativeUndo,
	Open,
	SealInput,
} from "./cert.js";
export {
	acceptReversal,
	certificateDigest,
	certificateId,
	checkDisclosure,
	claimCommitment,
	decodeCert,
	encodeCert,
	encodeOpen,
	issueNative,
	kidHex,
	openToken,
	parseNativeToken,
	parseOpenToken,
	referenceCorePlusSeal,
	sealCoversTrust,
	sealsVerify,
	signSeal,
	textValue,
	tokenOf,
	uintValue,
	verifySeal,
} from "./cert.js";
export type { ForbiddenKind, UndoReason } from "./domain.js";
export {
	ALG_ED25519,
	CERT_ID_BYTES,
	COMMITMENT_BYTES,
	CORE_PLUS_SEAL_BUDGET,
	DIGEST_BYTES,
	DST_CERT_ID,
	DST_ED25519,
	KID_BYTES,
	MAX_CERT_BYTES,
	MAX_DERIVED_TIER,
	MULTI_STACK_VIEW_DEFAULT,
	NATIVE_VERSION,
	NativeError,
	SALT_BYTES,
	SEAL_BYTES,
	SUBJECT_BYTES,
} from "./domain.js";
export type {
	AsOf,
	CheckAction,
	CheckOptions,
	CheckResult,
	LookupAnswer,
	NativeState,
} from "./hook.js";
export { checkCertificate, freshnessClock } from "./hook.js";
export { lookupStatus, openStatusRegistry } from "./http.js";
export type { LookupStatus, PublicLookup, PublicUndo } from "./lookup.js";
export { publicLookupJson, readPublicLookup } from "./lookup.js";
export type { Registry, StatusRow, SuiteRow } from "./registry.js";
export {
	createRegistry,
	ingestStatus,
	ingestSuite,
	loadRegistry,
} from "./registry.js";
export type { PinnedRegistry } from "./serve.js";
export { pinRegistry, serveTrustRegistry } from "./serve.js";
export type {
	Decay,
	DerivedTier,
	MultiStackView,
	OptedOut,
	StackReading,
	ViewOptions,
} from "./view.js";
export {
	deriveTier,
	multiStackViewDefault,
	readMultiStackView,
} from "./view.js";
