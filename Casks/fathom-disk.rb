# Homebrew cask for Fathom. Updated by the release workflow; do not edit by hand.
# Named fathom-disk because Homebrew's own "fathom" cask is an unrelated app.
#   brew tap bete7512/fathom https://github.com/bete7512/fathom
#   brew trust --cask bete7512/fathom/fathom-disk
#   brew install --cask bete7512/fathom/fathom-disk
cask "fathom-disk" do
  arch arm: "aarch64", intel: "x64"

  version "0.1.0"
  sha256 arm:   "c26697f51e65e37b8d4fc111e47aac46f7fadc95d513de04da590dde4c1e4d9c",
         intel: "0fb7ce282cc599c0c61214c88f2d4046539ceec3ed55145f3af2286a5e6e8214"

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
