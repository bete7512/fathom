# Homebrew cask for Fathom. Updated by the release workflow; do not edit by hand.
# Named fathom-disk because Homebrew's own "fathom" cask is an unrelated app.
#   brew tap bete7512/fathom https://github.com/bete7512/fathom
#   brew trust --cask bete7512/fathom/fathom-disk
#   brew install --cask bete7512/fathom/fathom-disk
cask "fathom-disk" do
  arch arm: "aarch64", intel: "x64"

  version "0.1.1"
  sha256 arm:   "b3f1c0d1ea1dd95d26a5dbdc4c2d96d491c3e354ea8090f7a742b3e5358b1981",
         intel: "e29eae833d1f56b68b23e6bd4127f0375459ec82bbd39ca1c1dd7cd74956a392"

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
