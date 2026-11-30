/**
 * Offline scan of added diff lines. The receipt stores one bit.
 * Matching text is not recorded and is not sent anywhere.
 */

const PATTERNS: readonly RegExp[] = [
	/AKIA[0-9A-Z]{16}/,
	/ASIA[0-9A-Z]{16}/,
	/-----BEGIN [A-Z ]*PRIVATE KEY-----/,
	/ghp_[A-Za-z0-9]{20,}/,
	/gho_[A-Za-z0-9]{20,}/,
	/github_pat_[A-Za-z0-9_]{22,}/,
	/sk_live_[0-9a-zA-Z]{16,}/,
	/rk_live_[0-9a-zA-Z]{16,}/,
	/xox[baprs]-[0-9A-Za-z-]{10,}/,
	/AIza[0-9A-Za-z\-_]{35}/,
];

export function secretBit(diff: Uint8Array): 0 | 1 {
	const text = Buffer.from(diff).toString("latin1");
	for (const line of text.split("\n")) {
		if (!line.startsWith("+") || line.startsWith("+++ ")) {
			continue;
		}
		const added = line.slice(1);
		for (const pattern of PATTERNS) {
			if (pattern.test(added)) {
				return 1;
			}
		}
	}
	return 0;
}
