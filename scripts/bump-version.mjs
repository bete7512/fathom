// Set the version everywhere it lives, so a release tag and the app agree:
//   node scripts/bump-version.mjs 0.2.0
// Updates Cargo.toml (workspace), package.json, package-lock.json,
// src-tauri/tauri.conf.json and Cargo.lock.
import { readFileSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";

const v = process.argv[2]?.replace(/^v/, "");
if (!v || !/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(v)) {
  console.error("usage: node scripts/bump-version.mjs <semver>, e.g. 0.2.0 or 0.2.0-beta.1");
  process.exit(2);
}

const edit = (file, f) => writeFileSync(file, f(readFileSync(file, "utf8")));

edit("Cargo.toml", (s) =>
  s.replace(/(\[workspace\.package\][^[]*?\nversion\s*=\s*")[^"]+(")/, `$1${v}$2`),
);
for (const file of ["package.json", "src-tauri/tauri.conf.json"]) {
  edit(file, (s) => {
    const j = JSON.parse(s);
    j.version = v;
    return JSON.stringify(j, null, 2) + "\n";
  });
}
edit("package-lock.json", (s) => {
  const j = JSON.parse(s);
  j.version = v;
  if (j.packages?.[""]) j.packages[""].version = v;
  return JSON.stringify(j, null, 2) + "\n";
});
const r = spawnSync("cargo", ["update", "--workspace", "--offline"], { stdio: "inherit" });
if (r.status !== 0) spawnSync("cargo", ["update", "--workspace"], { stdio: "inherit" });

console.log(`Version set to ${v}. Next:
  1. Add a "## [${v}]" section to CHANGELOG.md
  2. git commit -am "Release v${v}" && git tag v${v} && git push && git push origin v${v}`);
