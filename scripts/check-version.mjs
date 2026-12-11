// Fail if a tag (e.g. v0.2.0) does not match the versions in the repo.
//   node scripts/check-version.mjs v0.2.0
import { readFileSync } from "node:fs";

const tag = (process.argv[2] ?? "").replace(/^refs\/tags\//, "").replace(/^v/, "");
const cargo = readFileSync("Cargo.toml", "utf8").match(/\[workspace\.package\][^[]*?\nversion\s*=\s*"([^"]+)"/)?.[1];
const pkg = JSON.parse(readFileSync("package.json", "utf8")).version;
const tauri = JSON.parse(readFileSync("src-tauri/tauri.conf.json", "utf8")).version;
const found = { tag, "Cargo.toml": cargo, "package.json": pkg, "tauri.conf.json": tauri };
if (new Set(Object.values(found)).size !== 1) {
  console.error("Version mismatch:", found, "\nRun: node scripts/bump-version.mjs <version>");
  process.exit(1);
}
console.log(`Version ${tag} matches everywhere.`);
