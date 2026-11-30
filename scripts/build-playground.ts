import { cpSync, mkdirSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const dest = join(root, "playground", "dist");
rmSync(dest, { recursive: true, force: true });
mkdirSync(join(dest, "lib"), { recursive: true });
cpSync(join(root, "dist", "v1_1"), join(dest, "lib"), { recursive: true });
for (const file of ["index.html", "app.js", "styles.css"]) {
	cpSync(join(root, "playground", file), join(dest, file));
}
