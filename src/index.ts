export { canonicalSigningBytes } from "./canonical.js";
export { compose } from "./compose.js";
export { issue } from "./issue.js";
export { generateKeyPair } from "./keys.js";
export type {
	AgentBehavior,
	Certificate,
	CertificateKind,
	CertificatePayload,
	ComposeOptions,
	Composition,
	ErrorCode,
	Evidence,
	EvidenceCase,
	HeldOutCase,
	HeldOutSuite,
	IssueOptions,
	KeyPair,
	VerifyFail,
	VerifyFailure,
	VerifyOptions,
	VerifyPass,
	VerifyResult,
} from "./types.js";
export {
	CERTIFICATE_VERSION,
	CertificateError,
} from "./types.js";
export { verify } from "./verify.js";
