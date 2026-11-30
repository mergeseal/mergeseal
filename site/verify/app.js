import { flipOneByte } from "./decode.js";
import { createVerifier } from "./engine.js";
import { SAMPLE } from "./sample.js";
import { WASM_BYTES } from "./wasm.js";

const form = document.querySelector("#verify-form");
const tokenBox = document.querySelector("#token");
const keyBox = document.querySelector("#public-key");
const nowBox = document.querySelector("#now");
const loadButton = document.querySelector("#load-sample");
const tamperButton = document.querySelector("#tamper-byte");
const verifyButton = document.querySelector("#verify");
const verdict = document.querySelector("#verdict");
const tier = document.querySelector("#tier");
const checks = document.querySelector("#checks");
const timestamp = document.querySelector("#timestamp");
const bytes = document.querySelector("#bytes");
const jsonBox = document.querySelector("#json");
const copyButton = document.querySelector("#copy");
const copyState = document.querySelector("#copy-state");

if (
	!(form instanceof HTMLFormElement) ||
	!(tokenBox instanceof HTMLTextAreaElement) ||
	!(keyBox instanceof HTMLInputElement) ||
	!(nowBox instanceof HTMLInputElement) ||
	!(loadButton instanceof HTMLButtonElement) ||
	!(tamperButton instanceof HTMLButtonElement) ||
	!(verifyButton instanceof HTMLButtonElement) ||
	!(verdict instanceof HTMLElement) ||
	!(tier instanceof HTMLElement) ||
	!(checks instanceof HTMLElement) ||
	!(timestamp instanceof HTMLElement) ||
	!(bytes instanceof HTMLElement) ||
	!(jsonBox instanceof HTMLElement) ||
	!(copyButton instanceof HTMLButtonElement) ||
	!(copyState instanceof HTMLElement)
) {
	throw new Error("verify page is incomplete");
}

const CHECK_ROWS = [
	["parsed", "Parsed"],
	["budget", "Within 192 bytes"],
	["oneSeal", "One seal"],
	["bare", "Bare core"],
	["trust", "Covers subject and core"],
	["seal", "Ed25519 seal"],
	["fresh", "Fresh"],
	["stale", "Stale"],
	["expired", "Expired"],
	["times", "Timestamps ordered"],
];

let verifier;
let initFailed = false;
verifyButton.disabled = true;

form.addEventListener("submit", (event) => {
	event.preventDefault();
	if (initFailed || verifier === undefined) {
		if (initFailed) {
			showInitFailure();
		}
		return;
	}
	render(
		verifier.verify({
			token: tokenBox.value,
			publicKey: keyBox.value,
			nowMs: nowBox.value,
		}),
	);
});

loadButton.addEventListener("click", () => {
	if (initFailed) {
		return;
	}
	tokenBox.value = SAMPLE.token;
	keyBox.value = SAMPLE.publicKey;
	nowBox.value = SAMPLE.nowMs;
	clearResult();
});

tamperButton.addEventListener("click", () => {
	if (initFailed || verifier === undefined) {
		return;
	}
	const flipped = flipOneByte(SAMPLE.token);
	if (flipped === undefined) {
		return;
	}
	tokenBox.value = flipped;
	keyBox.value = SAMPLE.publicKey;
	nowBox.value = SAMPLE.nowMs;
	render(
		verifier.verify({
			token: flipped,
			publicKey: SAMPLE.publicKey,
			nowMs: SAMPLE.nowMs,
		}),
	);
});

try {
	verifier = await createVerifier(WASM_BYTES);
	verifyButton.disabled = false;
	tamperButton.disabled = false;
} catch {
	initFailed = true;
	verifyButton.disabled = true;
	loadButton.disabled = true;
	tamperButton.disabled = true;
	showInitFailure();
}

copyButton.addEventListener("click", () => {
	const text = jsonBox.textContent ?? "";
	if (text === "") {
		return;
	}
	void copyText(text).then((ok) => {
		copyState.textContent = ok ? "Copied" : "Select the JSON to copy it.";
	});
});

function render(result) {
	verdict.dataset.state = result.ok ? "valid" : "invalid";
	verdict.textContent = result.ok ? "Valid" : "Invalid";
	tier.textContent = result.tier === null ? "Unavailable" : String(result.tier);
	checks.replaceChildren();
	for (const [key, label] of CHECK_ROWS) {
		const item = document.createElement("li");
		item.textContent = `${label}: ${result.checks[key] ? "yes" : "no"}`;
		checks.append(item);
	}
	timestamp.replaceChildren();
	for (const line of [
		["Now", result.timestamp.nowMs],
		["Issued", result.timestamp.issuedAtMs],
		["Fresh until", result.timestamp.freshUntilMs],
		["Expires", result.timestamp.expiresAtMs],
	]) {
		const item = document.createElement("li");
		item.textContent = `${line[0]}: ${stamp(line[1])}`;
		timestamp.append(item);
	}
	bytes.textContent =
		result.bytes === null ? "Unavailable" : `${result.bytes} bytes`;
	jsonBox.textContent = JSON.stringify(result, null, 2);
	copyButton.disabled = false;
	copyState.textContent = "";
}

function showInitFailure() {
	verdict.dataset.state = "invalid";
	verdict.textContent = "The local verifier did not load.";
}

function clearResult() {
	verdict.dataset.state = "idle";
	verdict.textContent = "Waiting for a seal.";
	tier.textContent = "";
	checks.replaceChildren();
	timestamp.replaceChildren();
	bytes.textContent = "";
	jsonBox.textContent = "";
	copyButton.disabled = true;
	copyState.textContent = "";
}

function stamp(value) {
	if (value === null) {
		return "unavailable";
	}
	return `${new Date(value).toISOString()} (${value})`;
}

async function copyText(text) {
	if (window.isSecureContext && navigator.clipboard !== undefined) {
		try {
			await navigator.clipboard.writeText(text);
			return true;
		} catch {
			return copyWithSelection(text);
		}
	}
	return copyWithSelection(text);
}

function copyWithSelection(text) {
	const area = document.createElement("textarea");
	area.value = text;
	area.setAttribute("readonly", "");
	document.body.append(area);
	area.select();
	let ok = false;
	try {
		ok = document.execCommand("copy");
	} catch {
		ok = false;
	}
	area.remove();
	return ok;
}
