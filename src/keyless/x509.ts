/**
 * Ed25519 code-signing certificates for a Fulcio-shaped keyless seal.
 * The leaf SAN is the GitHub Actions workflow URI. The OIDC issuer is
 * extension 1.3.6.1.4.1.57264.1.8, a DER UTF8String.
 *
 * Copyright 2026 MergeSeal
 * MergeSeal <team@mergeseal.dev>
 */

import { X509Certificate } from "node:crypto";

import { bytesEqual, fromHex, utf8 } from "../v1_1/bytes.js";
import { sha256 } from "../v1_1/domain.js";
import { signMessage } from "../v1_1/ed25519.js";
import {
	type DerNode,
	derBitString,
	derBoolean,
	derInteger,
	derOid,
	derUtf8,
	encodePem,
	oidContent,
	parseDer,
	sequence,
	tlv,
} from "./asn1.js";
import { KeylessUsageError, KeylessVerifyError } from "./errors.js";

const OID_ED25519 = "1.3.101.112";
const OID_CN = "2.5.4.3";
const OID_BASIC = "2.5.29.19";
const OID_KEY_USAGE = "2.5.29.15";
const OID_SAN = "2.5.29.17";
const OID_EKU = "2.5.29.37";
const OID_CODE_SIGNING = "1.3.6.1.5.5.7.3.3";
const OID_ISSUER_V1 = "1.3.6.1.4.1.57264.1.1";
const OID_ISSUER_V2 = "1.3.6.1.4.1.57264.1.8";
const OID_TOKEN_SUBJECT = "1.3.6.1.4.1.57264.1.24";

const ED_ALG = sequence([derOid(OID_ED25519)]);

export const CERTIFICATE_LIFETIME_MS = 10 * 60 * 1000;

export type CertificateAuthority = {
	readonly commonName: string;
	readonly privateKey: string;
	readonly certificateDer: Uint8Array;
	readonly certificatePem: string;
	readonly subjectDer: Uint8Array;
};

export type LeafCertificate = {
	readonly der: Uint8Array;
	readonly pem: string;
	readonly notBeforeMs: number;
	readonly notAfterMs: number;
};

export type LeafIdentity = {
	readonly names: readonly string[];
	readonly issuer: string;
	readonly notBeforeMs: number;
	readonly notAfterMs: number;
	readonly publicKey: Uint8Array;
};

export function certificateWindow(issuedAtSeconds: number): {
	readonly notBeforeMs: number;
	readonly notAfterMs: number;
} {
	if (!Number.isSafeInteger(issuedAtSeconds) || issuedAtSeconds < 0) {
		throw new KeylessUsageError("oidc iat is not a time");
	}
	const notBeforeMs = issuedAtSeconds * 1000;
	return {
		notBeforeMs,
		notAfterMs: notBeforeMs + CERTIFICATE_LIFETIME_MS,
	};
}

export function createCertificateAuthority(input: {
	readonly commonName: string;
	readonly privateKey: string;
	readonly publicKey: Uint8Array;
	readonly notBeforeMs: number;
	readonly notAfterMs: number;
	readonly pathLenConstraint?: number;
}): CertificateAuthority {
	assertTimes(input.notBeforeMs, input.notAfterMs);
	const subject = directoryName(input.commonName);
	const tbs = certificateBody({
		serial: serialBytes(
			"ca",
			input.publicKey,
			input.notBeforeMs,
			input.commonName,
		),
		issuer: subject,
		subject,
		notBeforeMs: input.notBeforeMs,
		notAfterMs: input.notAfterMs,
		publicKey: input.publicKey,
		extensions: [
			keyUsage(0x06, 1),
			basicConstraints(true, input.pathLenConstraint),
		],
	});
	const der = signCertificate(tbs, input.privateKey);
	const pem = encodePem("CERTIFICATE", der);
	assertIssued(pem, pem);
	return {
		commonName: input.commonName,
		privateKey: input.privateKey,
		certificateDer: der,
		certificatePem: pem,
		subjectDer: subject,
	};
}

export function issueCodeSigningCertificate(input: {
	readonly issuer: CertificateAuthority;
	readonly publicKey: Uint8Array;
	readonly certificateIdentity: string;
	readonly oidcIssuer: string;
	readonly tokenSubject: string;
	readonly notBeforeMs: number;
	readonly notAfterMs: number;
}): LeafCertificate {
	const issued = issueCodeSigningCertificateSignedBy({
		issuerPrivateKey: input.issuer.privateKey,
		issuerName: input.issuer.subjectDer,
		issuerCertificatePem: input.issuer.certificatePem,
		publicKey: input.publicKey,
		certificateIdentity: input.certificateIdentity,
		oidcIssuer: input.oidcIssuer,
		tokenSubject: input.tokenSubject,
		notBeforeMs: input.notBeforeMs,
		notAfterMs: input.notAfterMs,
	});
	assertIssued(issued.pem, input.issuer.certificatePem);
	return issued;
}

/**
 * Subject name of a code-signing leaf. A forged child uses this as its
 * issuer name when the signer is that leaf.
 */
export function codeSigningSubjectDer(): Uint8Array {
	return directoryName("keyless");
}

/**
 * Signs a code-signing certificate. This does not decide that the issuer
 * is a CA. Verification does.
 */
export function issueCodeSigningCertificateSignedBy(input: {
	readonly issuerPrivateKey: string;
	readonly issuerName: Uint8Array;
	readonly issuerCertificatePem: string;
	readonly publicKey: Uint8Array;
	readonly certificateIdentity: string;
	readonly oidcIssuer: string;
	readonly tokenSubject: string;
	readonly notBeforeMs: number;
	readonly notAfterMs: number;
	readonly keyCertSign?: boolean;
}): LeafCertificate {
	assertTimes(input.notBeforeMs, input.notAfterMs);
	assertAscii(input.certificateIdentity, "certificate identity");
	assertAscii(input.oidcIssuer, "oidc issuer");
	const tbs = certificateBody({
		serial: serialBytes(
			"leaf",
			input.publicKey,
			input.notBeforeMs,
			input.certificateIdentity,
		),
		issuer: input.issuerName,
		subject: codeSigningSubjectDer(),
		notBeforeMs: input.notBeforeMs,
		notAfterMs: input.notAfterMs,
		publicKey: input.publicKey,
		extensions: [
			keyUsage(
				input.keyCertSign === true ? 0x84 : 0x80,
				input.keyCertSign === true ? 2 : 7,
			),
			basicConstraints(false, undefined),
			extendedKeyUsage(),
			subjectAltName(input.certificateIdentity),
			utf8Extension(OID_ISSUER_V2, input.oidcIssuer),
			utf8Extension(OID_TOKEN_SUBJECT, input.tokenSubject),
		],
	});
	const der = signCertificate(tbs, input.issuerPrivateKey);
	const pem = encodePem("CERTIFICATE", der);
	return {
		der,
		pem,
		notBeforeMs: input.notBeforeMs,
		notAfterMs: input.notAfterMs,
	};
}

/** A CA certificate signed by another CA. The new key is `privateKey`. */
export function issueCaCertificate(input: {
	readonly issuer: CertificateAuthority;
	readonly commonName: string;
	readonly privateKey: string;
	readonly publicKey: Uint8Array;
	readonly notBeforeMs: number;
	readonly notAfterMs: number;
	readonly pathLenConstraint?: number;
}): CertificateAuthority {
	assertTimes(input.notBeforeMs, input.notAfterMs);
	const subject = directoryName(input.commonName);
	const tbs = certificateBody({
		serial: serialBytes(
			"ica",
			input.publicKey,
			input.notBeforeMs,
			input.commonName,
		),
		issuer: input.issuer.subjectDer,
		subject,
		notBeforeMs: input.notBeforeMs,
		notAfterMs: input.notAfterMs,
		publicKey: input.publicKey,
		extensions: [
			keyUsage(0x06, 1),
			basicConstraints(true, input.pathLenConstraint),
		],
	});
	const der = signCertificate(tbs, input.issuer.privateKey);
	const pem = encodePem("CERTIFICATE", der);
	assertIssued(pem, input.issuer.certificatePem);
	return {
		commonName: input.commonName,
		privateKey: input.privateKey,
		certificateDer: der,
		certificatePem: pem,
		subjectDer: subject,
	};
}

export function publicKeyPem(publicKey: Uint8Array): string {
	return encodePem("PUBLIC KEY", subjectPublicKey(publicKey));
}

export function splitCertificates(pem: string): string[] {
	const matches = pem.match(
		/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/gu,
	);
	return matches ?? [];
}

/** The chain links, and the leaf was signed by the trusted root. */
export function chainTrusts(
	chain: readonly string[],
	rootPem: string,
	nowMs: number,
): LeafIdentity {
	if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
		throw new KeylessUsageError("now must be a millisecond timestamp");
	}
	const linked = linkChain(chain, nowMs);
	const trusted = oneCertificate(rootPem);
	if (!signedBy(linked.current, trusted)) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	if (!insideWindow(trusted, nowMs)) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	if (!sameCertificate(linked.current, trusted)) {
		assertIssuer(trusted, linked.length - 1);
	} else if (linked.length === 1) {
		assertIssuer(trusted, 0);
	}
	return linked.identity;
}

/**
 * Leaf and parents form one chain. No external root. Time is checked
 * only when `nowMs` is set, so a seal can attach a certificate whose
 * window is fixed by the test token rather than the wall clock.
 */
export function linkedChain(
	chain: readonly string[],
	nowMs: number | undefined,
): LeafIdentity {
	const linked = linkChain(chain, nowMs);
	// No trust anchor is supplied here. A lone certificate must sign itself.
	if (linked.length === 1 && !signedBy(linked.current, linked.current)) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	return linked.identity;
}

function linkChain(
	chain: readonly string[],
	nowMs: number | undefined,
): {
	readonly identity: LeafIdentity;
	readonly current: X509Certificate;
	readonly length: number;
} {
	if (chain.length === 0) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	const links = chain.map((pem) => oneCertificate(pem));
	const leaf = links[0];
	if (leaf === undefined) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	assertEndEntity(leaf);
	let current = leaf;
	for (let index = 1; index < links.length; index += 1) {
		const parent = links[index];
		if (parent === undefined || !signedBy(current, parent)) {
			throw new KeylessVerifyError("invalid_certificate");
		}
		assertIssuer(parent, index - 1);
		if (nowMs !== undefined && !insideWindow(parent, nowMs)) {
			throw new KeylessVerifyError("invalid_certificate");
		}
		current = parent;
	}
	const identity = readLeaf(leaf);
	if (
		nowMs !== undefined &&
		(nowMs < identity.notBeforeMs || nowMs >= identity.notAfterMs)
	) {
		throw new KeylessVerifyError("expired");
	}
	return { identity, current, length: links.length };
}

function readLeaf(cert: X509Certificate): LeafIdentity {
	let der: Uint8Array;
	try {
		der = new Uint8Array(cert.raw);
	} catch {
		throw new KeylessVerifyError("invalid_certificate");
	}
	const parsed = parseCertificate(der);
	if (!parsed.digitalSignature || !parsed.codeSigning) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	if (parsed.issuer === undefined || parsed.names.length === 0) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	const publicKey = ed25519PublicKey(cert);
	return {
		names: parsed.names,
		issuer: parsed.issuer,
		notBeforeMs: parsed.notBeforeMs,
		notAfterMs: parsed.notAfterMs,
		publicKey,
	};
}

type CertConstraints = {
	readonly ca: boolean;
	readonly pathLen: number | undefined;
	readonly hasKeyUsage: boolean;
	readonly keyCertSign: boolean;
};

function parseCertificate(der: Uint8Array): {
	readonly names: readonly string[];
	readonly issuer: string | undefined;
	readonly notBeforeMs: number;
	readonly notAfterMs: number;
	readonly digitalSignature: boolean;
	readonly codeSigning: boolean;
	readonly constraints: CertConstraints;
} {
	const cert = parseDer(der);
	if (cert.tag !== 0x30 || cert.children.length < 1) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	const body = cert.children[0];
	if (body === undefined || body.tag !== 0x30) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	const validity = body.children[4];
	const extensions = body.children.find((child) => child.tag === 0xa3);
	if (
		validity === undefined ||
		validity.children.length !== 2 ||
		extensions === undefined ||
		extensions.children.length !== 1
	) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	const notBefore = validity.children[0];
	const notAfter = validity.children[1];
	const extensionList = extensions.children[0];
	if (
		notBefore === undefined ||
		notAfter === undefined ||
		extensionList === undefined
	) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	const fields = readExtensions(extensionList);
	return {
		names: fields.names,
		issuer: fields.issuer,
		notBeforeMs: readTime(notBefore),
		notAfterMs: readTime(notAfter),
		digitalSignature: fields.digitalSignature,
		codeSigning: fields.codeSigning,
		constraints: fields.constraints,
	};
}

function readExtensions(list: DerNode): {
	readonly names: readonly string[];
	readonly issuer: string | undefined;
	readonly digitalSignature: boolean;
	readonly codeSigning: boolean;
	readonly constraints: CertConstraints;
} {
	if (list.tag !== 0x30) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	const names: string[] = [];
	let issuerV1: string | undefined;
	let issuerV2: string | undefined;
	let digitalSignature = false;
	let codeSigning = false;
	let sawBasic = false;
	let sawKeyUsage = false;
	let ca = false;
	let pathLen: number | undefined;
	let keyCertSign = false;
	for (const extension of list.children) {
		const oid = extension.children[0];
		if (extension.tag !== 0x30 || oid === undefined || oid.tag !== 0x06) {
			throw new KeylessVerifyError("invalid_certificate");
		}
		const valueNode = extension.children[extension.children.length - 1];
		if (valueNode === undefined || valueNode.tag !== 0x04) {
			throw new KeylessVerifyError("invalid_certificate");
		}
		const value = valueNode.value;
		if (oidEquals(oid, OID_SAN)) {
			names.push(...readGeneralNames(value));
		} else if (oidEquals(oid, OID_ISSUER_V2)) {
			issuerV2 = readUtf8String(value);
		} else if (oidEquals(oid, OID_ISSUER_V1)) {
			issuerV1 = decodeUtf8(value);
		} else if (oidEquals(oid, OID_BASIC)) {
			if (sawBasic) {
				throw new KeylessVerifyError("invalid_certificate");
			}
			sawBasic = true;
			const basic = readBasicConstraints(value);
			ca = basic.ca;
			pathLen = basic.pathLen;
		} else if (oidEquals(oid, OID_KEY_USAGE)) {
			if (sawKeyUsage) {
				throw new KeylessVerifyError("invalid_certificate");
			}
			sawKeyUsage = true;
			digitalSignature = keyUsageBit(value, 0);
			keyCertSign = keyUsageBit(value, 5);
		} else if (oidEquals(oid, OID_EKU)) {
			codeSigning = ekuHasCodeSigning(value);
		}
	}
	if (
		issuerV1 !== undefined &&
		issuerV2 !== undefined &&
		issuerV1 !== issuerV2
	) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	return {
		names,
		issuer: issuerV2 ?? issuerV1,
		digitalSignature,
		codeSigning,
		constraints: {
			ca,
			pathLen,
			hasKeyUsage: sawKeyUsage,
			keyCertSign,
		},
	};
}

function readBasicConstraints(value: Uint8Array): {
	readonly ca: boolean;
	readonly pathLen: number | undefined;
} {
	const body = parseDer(value);
	if (body.tag !== 0x30) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	let ca = false;
	let index = 0;
	const first = body.children[0];
	if (first !== undefined && first.tag === 0x01) {
		if (first.value.length !== 1) {
			throw new KeylessVerifyError("invalid_certificate");
		}
		const bit = first.value[0] ?? 0;
		if (bit !== 0x00 && bit !== 0xff) {
			throw new KeylessVerifyError("invalid_certificate");
		}
		ca = bit === 0xff;
		index = 1;
	}
	const next = body.children[index];
	if (next === undefined) {
		return { ca, pathLen: undefined };
	}
	if (!ca || next.tag !== 0x02 || body.children.length !== index + 1) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	return { ca, pathLen: readDerInteger(next.value) };
}

function readDerInteger(bytes: Uint8Array): number {
	if (bytes.length < 1 || bytes.length > 4 || ((bytes[0] ?? 0) & 0x80) !== 0) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	let value = 0;
	for (const byte of bytes) {
		value = value * 256 + byte;
	}
	if (!Number.isSafeInteger(value)) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	return value;
}

function readGeneralNames(value: Uint8Array): string[] {
	const names = parseDer(value);
	if (names.tag !== 0x30) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	const found: string[] = [];
	for (const name of names.children) {
		if (name.tag === 0x86 || name.tag === 0x81) {
			found.push(decodeAscii(name.value));
		}
	}
	return found;
}

function readUtf8String(value: Uint8Array): string {
	const text = parseDer(value);
	if (text.tag !== 0x0c) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	return decodeUtf8(text.value);
}

function keyUsageBit(value: Uint8Array, bit: number): boolean {
	const bits = parseDer(value);
	if (bits.tag !== 0x03 || bits.value.length < 2) {
		return false;
	}
	const unused = bits.value[0] ?? 0;
	if (unused > 7) {
		return false;
	}
	const data = bits.value.subarray(1);
	const totalBits = data.length * 8 - unused;
	if (bit >= totalBits) {
		return false;
	}
	const byte = data[bit >> 3] ?? 0;
	const mask = 0x80 >> (bit & 7);
	return (byte & mask) !== 0;
}

function constraintsOf(cert: X509Certificate): CertConstraints {
	return parseCertificate(new Uint8Array(cert.raw)).constraints;
}

/** An end-entity certificate must not be a CA. */
function assertEndEntity(cert: X509Certificate): void {
	if (constraintsOf(cert).ca) {
		throw new KeylessVerifyError("invalid_certificate");
	}
}

/**
 * RFC 5280: an issuer has cA true, keyCertSign, and room under
 * pathLenConstraint for the intermediates below it.
 */
function assertIssuer(cert: X509Certificate, intermediatesBelow: number): void {
	const constraints = constraintsOf(cert);
	if (!constraints.ca || !constraints.hasKeyUsage || !constraints.keyCertSign) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	if (
		constraints.pathLen !== undefined &&
		intermediatesBelow > constraints.pathLen
	) {
		throw new KeylessVerifyError("invalid_certificate");
	}
}

function sameCertificate(
	left: X509Certificate,
	right: X509Certificate,
): boolean {
	return bytesEqual(new Uint8Array(left.raw), new Uint8Array(right.raw));
}

function ekuHasCodeSigning(value: Uint8Array): boolean {
	const list = parseDer(value);
	if (list.tag !== 0x30) {
		return false;
	}
	const want = oidContent(OID_CODE_SIGNING);
	return list.children.some(
		(child) => child.tag === 0x06 && bytesEqual(child.value, want),
	);
}

function readTime(node: DerNode): number {
	const text = decodeAscii(node.value);
	let year = 0;
	let rest = "";
	if (node.tag === 0x17 && /^\d{12}Z$/u.test(text)) {
		const yy = Number(text.slice(0, 2));
		year = yy >= 50 ? 1900 + yy : 2000 + yy;
		rest = text.slice(2);
	} else if (node.tag === 0x18 && /^\d{14}Z$/u.test(text)) {
		year = Number(text.slice(0, 4));
		rest = text.slice(4);
	} else {
		throw new KeylessVerifyError("invalid_certificate");
	}
	const month = Number(rest.slice(0, 2));
	const day = Number(rest.slice(2, 4));
	const hour = Number(rest.slice(4, 6));
	const minute = Number(rest.slice(6, 8));
	const second = Number(rest.slice(8, 10));
	if (
		month < 1 ||
		month > 12 ||
		day < 1 ||
		hour > 23 ||
		minute > 59 ||
		second > 60
	) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	const ms = Date.UTC(year, month - 1, day, hour, minute, second);
	const back = new Date(ms);
	if (
		back.getUTCFullYear() !== year ||
		back.getUTCMonth() !== month - 1 ||
		back.getUTCDate() !== day
	) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	return ms;
}

function ed25519PublicKey(cert: X509Certificate): Uint8Array {
	const exported = cert.publicKey.export({ format: "der", type: "spki" });
	const der = new Uint8Array(exported);
	const prefix = fromHex("302a300506032b6570032100");
	const head = der.subarray(0, prefix.length);
	if (der.length !== prefix.length + 32 || !bytesEqual(head, prefix)) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	return der.subarray(prefix.length);
}

function oidEquals(node: DerNode, dotted: string): boolean {
	return bytesEqual(node.value, oidContent(dotted));
}

function insideWindow(cert: X509Certificate, nowMs: number): boolean {
	const from = Date.parse(cert.validFrom);
	const to = Date.parse(cert.validTo);
	if (!Number.isFinite(from) || !Number.isFinite(to)) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	return nowMs >= from && nowMs < to;
}

function oneCertificate(pem: string): X509Certificate {
	const parts = splitCertificates(pem);
	if (parts.length !== 1) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	const encoded = parts[0];
	if (encoded === undefined) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	try {
		return new X509Certificate(encoded);
	} catch {
		throw new KeylessVerifyError("invalid_certificate");
	}
}

function assertIssued(childPem: string, parentPem: string): void {
	const child = new X509Certificate(childPem);
	const parent = new X509Certificate(parentPem);
	if (!signedBy(child, parent)) {
		throw new KeylessVerifyError("invalid_certificate");
	}
}

function signedBy(child: X509Certificate, parent: X509Certificate): boolean {
	try {
		return child.checkIssued(parent) && child.verify(parent.publicKey);
	} catch {
		return false;
	}
}

function certificateBody(input: {
	readonly serial: Uint8Array;
	readonly issuer: Uint8Array;
	readonly subject: Uint8Array;
	readonly notBeforeMs: number;
	readonly notAfterMs: number;
	readonly publicKey: Uint8Array;
	readonly extensions: readonly Uint8Array[];
}): Uint8Array {
	const version = tlv(0xa0, derInteger(Uint8Array.of(2)));
	return sequence([
		version,
		derInteger(input.serial),
		ED_ALG,
		input.issuer,
		sequence([derTime(input.notBeforeMs), derTime(input.notAfterMs)]),
		input.subject,
		subjectPublicKey(input.publicKey),
		tlv(0xa3, sequence(input.extensions)),
	]);
}

function signCertificate(body: Uint8Array, privateKey: string): Uint8Array {
	const signature = signMessage(privateKey, body);
	if (signature.length !== 64) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	return sequence([body, ED_ALG, derBitString(signature)]);
}

function subjectPublicKey(publicKey: Uint8Array): Uint8Array {
	if (publicKey.length !== 32) {
		throw new KeylessUsageError("ephemeral public key must be 32 bytes");
	}
	return sequence([ED_ALG, derBitString(publicKey)]);
}

function directoryName(commonName: string): Uint8Array {
	const attribute = sequence([derOid(OID_CN), derUtf8(commonName)]);
	return sequence([tlv(0x31, attribute)]);
}

function keyUsage(bits: number, unused: number): Uint8Array {
	const bitString = tlv(0x03, Uint8Array.of(unused, bits));
	return extension(OID_KEY_USAGE, true, bitString);
}

function basicConstraints(
	ca: boolean,
	pathLen: number | undefined,
): Uint8Array {
	const parts: Uint8Array[] = [];
	if (ca) {
		parts.push(derBoolean(true));
	}
	if (pathLen !== undefined) {
		if (!ca || !Number.isSafeInteger(pathLen) || pathLen < 0 || pathLen > 255) {
			throw new KeylessUsageError("pathLenConstraint requires a CA");
		}
		parts.push(derInteger(Uint8Array.of(pathLen)));
	}
	return extension(OID_BASIC, true, sequence(parts));
}

function extendedKeyUsage(): Uint8Array {
	return extension(OID_EKU, false, sequence([derOid(OID_CODE_SIGNING)]));
}

function subjectAltName(uri: string): Uint8Array {
	return extension(OID_SAN, true, sequence([tlv(0x86, utf8(uri))]));
}

function utf8Extension(oid: string, text: string): Uint8Array {
	return extension(oid, false, derUtf8(text));
}

function extension(
	oid: string,
	critical: boolean,
	value: Uint8Array,
): Uint8Array {
	const parts = [derOid(oid)];
	if (critical) {
		parts.push(derBoolean(true));
	}
	parts.push(tlv(0x04, value));
	return sequence(parts);
}

function derTime(ms: number): Uint8Array {
	const date = new Date(ms);
	const year = date.getUTCFullYear();
	const stamp = `${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;
	if (year >= 1950 && year < 2050) {
		return tlv(0x17, utf8(`${String(year).slice(2)}${stamp}`));
	}
	return tlv(0x18, utf8(`${String(year)}${stamp}`));
}

function serialBytes(
	label: string,
	publicKey: Uint8Array,
	notBeforeMs: number,
	name: string,
): Uint8Array {
	const digest = sha256([
		utf8(label),
		publicKey,
		utf8(String(notBeforeMs)),
		utf8(name),
	]);
	const serial = new Uint8Array(digest.subarray(0, 16));
	serial[0] = (serial[0] ?? 0) & 0x7f;
	if (serial.every((byte) => byte === 0)) {
		serial[15] = 1;
	}
	return serial;
}

function assertTimes(notBeforeMs: number, notAfterMs: number): void {
	if (
		!Number.isSafeInteger(notBeforeMs) ||
		!Number.isSafeInteger(notAfterMs) ||
		notBeforeMs < 0 ||
		notAfterMs <= notBeforeMs ||
		notBeforeMs % 1000 !== 0 ||
		notAfterMs % 1000 !== 0
	) {
		throw new KeylessUsageError("certificate window is not whole seconds");
	}
}

function assertAscii(text: string, label: string): void {
	if (text.length < 1 || text.length > 512 || /[^\x20-\x7e]/u.test(text)) {
		throw new KeylessUsageError(`${label} is not a printable token`);
	}
}

function pad(value: number): string {
	return String(value).padStart(2, "0");
}

function decodeUtf8(bytes: Uint8Array): string {
	try {
		return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
	} catch {
		throw new KeylessVerifyError("invalid_certificate");
	}
}

function decodeAscii(bytes: Uint8Array): string {
	let out = "";
	for (const byte of bytes) {
		if (byte < 0x20 || byte > 0x7e) {
			throw new KeylessVerifyError("invalid_certificate");
		}
		out += String.fromCharCode(byte);
	}
	return out;
}
