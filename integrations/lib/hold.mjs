/**
 * Label helpers for the coding-gate action.
 * Same decisions as src/coding/hold.ts. The action checkout carries this
 * file, so a consumer repository does not need dist/coding/hold.js.
 *
 * Copyright 2026 MergeSeal.
 */

export function holdDecision(text) {
	let parsed;
	try {
		parsed = JSON.parse(text);
	} catch {
		return "unchanged";
	}
	if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
		return "unchanged";
	}
	if (typeof parsed.label !== "string" || parsed.label.length === 0) {
		return "unchanged";
	}
	if (parsed.hold === true) {
		if (parsed.requestReview !== false) {
			return "unchanged";
		}
		return "hold";
	}
	if (parsed.hold === false) {
		return "release";
	}
	return "unchanged";
}

export function formatLabelEdits(text, presentText) {
	let parsed;
	try {
		parsed = JSON.parse(text);
	} catch {
		return "";
	}
	if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
		return "";
	}
	const present =
		presentText === undefined ? undefined : presentNames(presentText);
	const lines = [];
	if (Array.isArray(parsed.remove)) {
		for (const item of parsed.remove) {
			if (!isLabelName(item)) {
				continue;
			}
			if (present !== undefined && !present.has(item)) {
				continue;
			}
			lines.push(`remove\t${item}`);
		}
	}
	if (Array.isArray(parsed.add)) {
		for (const item of parsed.add) {
			const line = addLine(item);
			if (line !== undefined) {
				lines.push(line);
			}
		}
	}
	return lines.length === 0 ? "" : `${lines.join("\n")}\n`;
}

export function encodeLabelName(name) {
	return encodeURIComponent(name);
}

export function labelAttachBody(name) {
	return JSON.stringify({ labels: [name] });
}

export function labelCreateBody(name, color, description) {
	return JSON.stringify({
		name,
		color: labelColor(color),
		description,
	});
}

export function labelUpdateBody(color, description) {
	return JSON.stringify({
		color: labelColor(color),
		description,
	});
}

function labelColor(color) {
	return color.replace(/^#/, "").toUpperCase();
}

function presentNames(text) {
	const names = new Set();
	for (const name of text.split("\n")) {
		if (name.length > 0) {
			names.add(name);
		}
	}
	return names;
}

function addLine(value) {
	if (!isRecord(value)) {
		return undefined;
	}
	const { name, color, description } = value;
	if (!isLabelName(name) || typeof color !== "string") {
		return undefined;
	}
	const hex = color.replace(/^#/, "").toUpperCase();
	if (!/^[0-9A-F]{6}$/.test(hex)) {
		return undefined;
	}
	const detail =
		typeof description === "string"
			? description
					.replaceAll("\t", " ")
					.replaceAll("\n", " ")
					.replaceAll("\r", " ")
			: "";
	return `add\t${name}\t${hex}\t${detail}`;
}

function isLabelName(value) {
	return (
		typeof value === "string" &&
		value.length > 0 &&
		!value.includes("\t") &&
		!value.includes("\n") &&
		!value.includes("\r")
	);
}

function isRecord(value) {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}
