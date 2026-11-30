const root = document.documentElement;
const storageKey = "mergeseal-theme";

function readSaved() {
	try {
		return localStorage.getItem(storageKey);
	} catch {
		return null;
	}
}

const saved = readSaved();
if (saved === "light" || saved === "dark") {
	root.dataset.theme = saved;
}

function activeTheme() {
	if (root.dataset.theme === "light" || root.dataset.theme === "dark") {
		return root.dataset.theme;
	}
	return window.matchMedia("(prefers-color-scheme: dark)").matches
		? "dark"
		: "light";
}

function labelFor(theme) {
	return theme === "dark" ? "Light" : "Dark";
}

function store(theme) {
	try {
		localStorage.setItem(storageKey, theme);
	} catch {
		return;
	}
}

document.addEventListener("DOMContentLoaded", () => {
	const button = document.querySelector("#theme");
	if (!(button instanceof HTMLButtonElement)) {
		return;
	}
	button.textContent = labelFor(activeTheme());
	button.addEventListener("click", () => {
		const next = activeTheme() === "dark" ? "light" : "dark";
		root.dataset.theme = next;
		store(next);
		button.textContent = labelFor(next);
	});
});
