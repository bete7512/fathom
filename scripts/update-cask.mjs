// Write Casks/fathom-disk.rb for a release, from its SHA256SUMS.txt:
//   node scripts/update-cask.mjs 0.1.0 path/to/SHA256SUMS.txt
import { readFileSync, writeFileSync } from "node:fs";

const v = (process.argv[2] ?? "").replace(/^v/, "");
const sums = readFileSync(process.argv[3], "utf8");
const sha = (name) => {
  const line = sums.split("\n").find((l) => l.trim().endsWith(` ${name}`) || l.trim().endsWith(`*${name}`));
  if (!line) throw new Error(`${name} is not in SHA256SUMS.txt`);
  return line.split(/\s+/)[0];
};
const arm = sha(`Fathom_${v}_aarch64.dmg`);
const intel = sha(`Fathom_${v}_x64.dmg`);

writeFileSync(
  "Casks/fathom-disk.rb",
  `# Homebrew cask for Fathom. Updated by the release workflow; do not edit by hand.
# Named fathom-disk because Homebrew's own "fathom" cask is an unrelated app.
#   brew tap bete7512/fathom https://github.com/bete7512/fathom
#   brew trust --cask bete7512/fathom/fathom-disk
#   brew install --cask bete7512/fathom/fathom-disk
cask "fathom-disk" do
  arch arm: "aarch64", intel: "x64"

  version "${v}"
  sha256 arm:   "${arm}",
         intel: "${intel}"

  url "https://github.com/bete7512/fathom/releases/download/v#{version}/Fathom_#{version}_#{arch}.dmg"
  name "Fathom"
  desc "Read-only disk usage analyzer that says what is safe to reclaim"
  homepage "https://github.com/bete7512/fathom"

  livecheck do
    url :url
    strategy :github_latest
  end

  # Both install Fathom.app.
  conflicts_with cask: "fathom"
  depends_on :macos

  app "Fathom.app"

  # Fathom is ad-hoc signed, not notarized yet.
  postflight_steps do
    run "/usr/bin/xattr", args: ["-dr", "com.apple.quarantine", "{{appdir}}/Fathom.app"], must_succeed: false
  end

  zap trash: [
    "~/Library/Application Support/fathom",
    "~/Library/Caches/io.github.fathom.desktop",
    "~/Library/WebKit/io.github.fathom.desktop",
  ]
end
`,
);
console.log(`Casks/fathom-disk.rb updated to ${v}`);
