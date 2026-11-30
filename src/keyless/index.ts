/**
 * Opt-in GitHub Actions keyless signing.
 * Static MERGESEAL_KEY sealing does not import a network call from here.
 *
 * Copyright 2026 MergeSeal
 * MergeSeal <team@mergeseal.dev>
 */

export type { KeylessBundle, SealResult } from "./bundle.js";
export {
	KEYLESS_MEDIA_TYPE,
	KEYLESS_PAYLOAD_TYPE,
	sealKeyless,
	verifyKeyless,
} from "./bundle.js";
export type { VerifyReason } from "./errors.js";
export { KeylessUsageError, KeylessVerifyError } from "./errors.js";
export { requestFulcioChain } from "./fulcio.js";
export type { GithubActionsToken } from "./oidc.js";
export {
	DEFAULT_FULCIO_URL,
	GITHUB_ACTIONS_ISSUER,
	readGithubActionsToken,
	requestOidcJwt,
	SIGSTORE_AUDIENCE,
} from "./oidc.js";
export type { CertificateAuthority, LeafCertificate } from "./x509.js";
export {
	CERTIFICATE_LIFETIME_MS,
	certificateWindow,
	chainTrusts,
	codeSigningSubjectDer,
	createCertificateAuthority,
	issueCaCertificate,
	issueCodeSigningCertificate,
	issueCodeSigningCertificateSignedBy,
	linkedChain,
	publicKeyPem,
	splitCertificates,
} from "./x509.js";
