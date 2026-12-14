// Synchronize project metadata only. No builds, Git operations or network calls.
import { readFileSync, writeFileSync } from "node:fs";

const check = process.argv[2] === "--check";
if (process.argv.length !== (check ? 3 : 2)) throw new Error("Usage: node scripts/sync-version.mjs [--check]");
const file = (path) => new URL("../" + path, import.meta.url);
const version = readFileSync(file("VERSION"), "utf8").trim();
if (!/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.test(version)
    || version.split(".").some((part) => Number(part) > 65535)) {
  throw new Error("VERSION must be MAJOR.MINOR.PATCH with each part between 0 and 65535");
}

const changes = new Map();
function update(path, pattern, expected, value) {
  const before = readFileSync(file(path), "utf8");
  let matches = 0;
  const after = before.replace(pattern, (_, prefix, previous, suffix) => {
    matches++;
    return prefix + value + suffix;
  });
  if (matches !== expected) throw new Error(path + ": unexpected metadata layout");
  if (path.endsWith(".json")) JSON.parse(after);
  if (before !== after) changes.set(path, after);
}

update("README.md", /(^## Latest Release\r?\n\r?\n\*\*v)([\d.]+)(\*\*)/gm, 1, version);
update("web/package.json", /^(  "version": ")([\d.]+)(")/gm, 1, version);
update("web/package-lock.json", /(^  "version": "|^    "": \{\r?\n      "name": "[^"]+",\r?\n      "version": ")([\d.]+)(")/gm, 2, version);
update("desktop/winres/winres.json", /("(?:version|file_version|product_version|FileVersion|ProductVersion)": ")([\d.]+)(")/g, 5, version + ".0");
update("cmd/artex/main.go", /^(var version = ")([\d.]+)(")/gm, 1, version);

for (const [path, contents] of changes) {
  if (!check) writeFileSync(file(path), contents);
  console.log((check ? "Out of sync: " : "Updated: ") + path);
}
if (check && changes.size) process.exitCode = 1;
else console.log("REartex v" + version + " metadata matches VERSION");
