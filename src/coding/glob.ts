/**
 * Path globs for the coding policy.
 * `*` stays inside one path segment. `**` spans segments.
 */

export function globMatch(pattern: string, path: string): boolean {
	return matchSegments(pattern.split("/"), path.split("/"), 0, 0);
}

function matchSegments(
	pattern: readonly string[],
	parts: readonly string[],
	patternIndex: number,
	partIndex: number,
): boolean {
	let pi = patternIndex;
	let ti = partIndex;
	while (pi < pattern.length && ti < parts.length) {
		const token = pattern[pi] ?? "";
		if (token === "**") {
			if (pi === pattern.length - 1) {
				return true;
			}
			for (let skip = ti; skip <= parts.length; skip += 1) {
				if (matchSegments(pattern, parts, pi + 1, skip)) {
					return true;
				}
			}
			return false;
		}
		const part = parts[ti];
		if (part === undefined || !segmentMatch(token, part)) {
			return false;
		}
		pi += 1;
		ti += 1;
	}
	while (pi < pattern.length && pattern[pi] === "**") {
		pi += 1;
	}
	return pi === pattern.length && ti === parts.length;
}

function segmentMatch(pattern: string, text: string): boolean {
	return matchStar(pattern, 0, text, 0);
}

function matchStar(
	pattern: string,
	patternIndex: number,
	text: string,
	textIndex: number,
): boolean {
	if (patternIndex === pattern.length) {
		return textIndex === text.length;
	}
	if (pattern[patternIndex] === "*") {
		if (matchStar(pattern, patternIndex + 1, text, textIndex)) {
			return true;
		}
		if (
			textIndex < text.length &&
			matchStar(pattern, patternIndex, text, textIndex + 1)
		) {
			return true;
		}
		return false;
	}
	if (textIndex === text.length) {
		return false;
	}
	const mark = pattern[patternIndex];
	const char = text[textIndex];
	if (mark !== "?" && mark !== char) {
		return false;
	}
	return matchStar(pattern, patternIndex + 1, text, textIndex + 1);
}
