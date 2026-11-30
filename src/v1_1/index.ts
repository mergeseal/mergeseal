/**
 * MergeSeal v1.1.
 * Canonical CBOR certificates, strict Ed25519, and offline revocation.
 */

export { base64UrlDecodeStrict, base64UrlEncode } from "./b64.js";
export {
	bytesEqual,
	compareBytes,
	concat,
	fromHex,
	toHex,
	utf8,
} from "./bytes.js";
export type { Cbor, MapEntry } from "./cbor.js";
export {
	asArray,
	asBytes,
	asText,
	asUint,
	CborError,
	cArray,
	cBytes,
	cInt,
	cMap,
	cText,
	decodeCanonical,
	decodeCbor,
	encodeCbor,
	readMap,
} from "./cbor.js";
export type {
	DelegateOptions,
	IssuedAgent,
	IssuedDelegation,
	IssueOptions,
	ParsedToken,
} from "./cert.js";
export {
	attenuated,
	decodeToken,
	delegateCertificate,
	deriveSwarmId,
	encodeChainToken,
	encodeToken,
	issueAgentCertificate,
	parseToken,
	signDomain,
	signedEnvelope,
} from "./cert.js";
export {
	DID_KEY_LENGTH,
	DID_KEY_PREFIX,
	formatDidKey,
	parseDidKey,
	parseEd25519PublicKey,
	readEd25519Key,
} from "./didkey.js";
export {
	agentId,
	asInteger,
	assertToken,
	asUint64,
	behaviorScoreBps,
	DST_ACTION,
	DST_AGENT_ID,
	DST_CERT,
	DST_DELEGATION,
	DST_REVOCATION_ROOT,
	DST_SWARM_ID,
	isToken,
	MAX_BUNDLE_BYTES,
	MAX_CAPABILITIES,
	MAX_CBOR_DEPTH,
	MAX_CERT_BYTES,
	MAX_CHAIN_CERTS,
	MAX_DELEGATION_HOPS,
	MAX_PRODUCTS,
	normalizeTokenList,
	SALT_BYTES,
	SCALE,
	SCORE_MAX_BPS,
	SURFACE,
	sha256,
	tdiv,
	WIRE_VERSION,
} from "./domain.js";
export {
	generateKeyPair,
	inspectPublicKey,
	inspectSignature,
	keyPairFromSeed,
	PUBLIC_KEY_BYTES,
	SEED_BYTES,
	SIGNATURE_BYTES,
	scalarBelowL,
	signMessage,
	verifyMessage,
} from "./ed25519.js";
export type { I128Limbs } from "./fixed.js";
export {
	decodeFixed,
	encodeFixed,
	I64_MAX,
	I64_MIN,
	I128_MAX,
	I128_MIN,
} from "./fixed.js";
export type { GoldenVectors } from "./golden.js";
export { buildGoldenVectors } from "./golden.js";
export { formatIssuerJwks, ISSUER_JWKS_PATH, parseIssuerJwks } from "./jwks.js";
export {
	claimLeaf,
	claimsRoot,
	decodeClaimProof,
	decodeProof,
	emptyRoot,
	encodeClaimProof,
	evaluateMembership,
	proveBoundary,
	proveClaim,
	revocationLeaf,
	revocationRoot,
	verifyClaimProof,
} from "./merkle.js";
export type {
	ActionProof,
	NonceStore,
	ProofFailure,
	ProofSuccess,
	ProofVerification,
} from "./pop.js";
export {
	actionCode,
	actionLane,
	commitDigest,
	createActionProof,
	createNonceStore,
	verifyActionProof,
} from "./pop.js";
export type {
	AgentDecision,
	AgentRequest,
	HeaderMap,
	McpLikeRequest,
	NodeLikeRequest,
	NodeLikeResponse,
	RequestOptions,
	RequestState,
} from "./request.js";
export {
	certBlocksAction,
	createHttpMiddleware,
	createMcpMiddleware,
	readHeader,
	verifyAgentRequest,
} from "./request.js";
export { signRevocationSnapshot, snapshotBody } from "./revocation.js";
export type {
	ActionKind,
	AgentBehavior,
	AgentCertView,
	CertKind,
	CertView,
	ClaimCheck,
	ClaimInput,
	ClaimProof,
	ClaimValue,
	DelegationCertView,
	EncodingFailure,
	ErrorCode,
	FreshnessState,
	HeldOutCase,
	HeldOutSuite,
	IssuerKey,
	IssuerKeyset,
	KeyPair,
	Meet,
	MerkleStep,
	NonceLane,
	NonInclusionProof,
	ProofNode,
	RejectReason,
	RevocationSnapshot,
	Staple,
	VerifyResult,
} from "./types.js";
export { assertNever, CertificateError } from "./types.js";
export type { VerifyOptions } from "./verify.js";
export { verifyCertificate } from "./verify.js";
