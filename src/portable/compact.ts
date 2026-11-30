/**
 * A portable certificate is the native core plus one trust seal, at most 192 bytes.
 */

import {
	type IssuedNative,
	parseNativeToken,
	sealCoversTrust,
} from "../native/cert.js";
import { CORE_PLUS_SEAL_BUDGET } from "../native/domain.js";
import { PortableError } from "./domain.js";

export function readCompact(token: string): IssuedNative {
	const parsed = parseNativeToken(token);
	if (parsed === undefined) {
		throw new PortableError("invalid", "certificate is malformed");
	}
	if (
		parsed.cert.seals.length !== 1 ||
		parsed.cert.claims.size !== 0 ||
		parsed.cert.undo !== undefined
	) {
		throw new PortableError(
			"budget",
			"portable certificate is core plus one seal",
		);
	}
	if (parsed.bytes.length > CORE_PLUS_SEAL_BUDGET) {
		throw new PortableError(
			"budget",
			`certificate is ${parsed.bytes.length} bytes`,
		);
	}
	if (!sealCoversTrust(parsed.cert)) {
		throw new PortableError("invalid", "seal must cover subject and core");
	}
	return parsed;
}
