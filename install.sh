#!/bin/sh
# Install Fathom from the latest GitHub release (Linux and macOS).
#
#   curl -fsSL https://raw.githubusercontent.com/bete7512/fathom/main/install.sh | sh
#   wget -qO- https://raw.githubusercontent.com/bete7512/fathom/main/install.sh | sh
#
# Or download it, read it, then run it:  sh install.sh
#
# Picks the right package: .deb (apt), .rpm (dnf/zypper/yum), AppImage
# (other Linux, installed to ~/.local/bin) or .dmg (macOS, to /Applications).
# Set FATHOM_VERSION=0.1.0 to install a specific version.
set -eu

REPO="bete7512/fathom"
say() { printf '\033[1mfathom:\033[0m %s\n' "$*"; }
die() { printf '\033[1;31mfathom:\033[0m %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "this installer needs '$1'"; }
need uname

# fetch URL [FILE]: print to stdout, or save to FILE. Uses curl or wget.
if command -v curl >/dev/null 2>&1; then
  fetch() { if [ $# -gt 1 ]; then curl -fL --progress-bar -o "$2" "$1"; else curl -fsSL "$1"; fi; }
elif command -v wget >/dev/null 2>&1; then
  fetch() { if [ $# -gt 1 ]; then wget -q -O "$2" "$1"; else wget -qO- "$1"; fi; }
else
  die "this installer needs curl or wget"
fi

if [ -n "${FATHOM_VERSION:-}" ]; then
  version="${FATHOM_VERSION#v}"
else
  version=$(fetch "https://api.github.com/repos/$REPO/releases/latest" |
    sed -n 's/.*"tag_name": *"v\{0,1\}\([^"]*\)".*/\1/p' | head -n1)
  [ -n "$version" ] || die "could not find the latest release"
fi
base="https://github.com/$REPO/releases/download/v$version"

sudo_cmd() {
  if [ "$(id -u)" -eq 0 ]; then "$@"; else need sudo; sudo "$@"; fi
}

os=$(uname -s)
arch=$(uname -m)
case "$os" in
  Linux)
    case "$arch" in
      x86_64 | amd64) deb_arch=amd64; rpm_arch=x86_64 ;;
      aarch64 | arm64) deb_arch=arm64; rpm_arch=aarch64 ;;
      *) die "unsupported CPU: $arch" ;;
    esac
    if command -v apt-get >/dev/null 2>&1; then
      file="fathom-disk_${version}_${deb_arch}.deb"; kind=deb
    elif command -v dnf >/dev/null 2>&1 || command -v zypper >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
      file="fathom-disk-${version}-1.${rpm_arch}.rpm"; kind=rpm
    elif [ "$deb_arch" = amd64 ]; then
      file="fathom-disk_${version}_amd64.AppImage"; kind=appimage
    else
      die "no package for this distribution on $arch; see https://github.com/$REPO/releases"
    fi
    ;;
  Darwin)
    case "$arch" in
      arm64) file="Fathom_${version}_aarch64.dmg" ;;
      x86_64) file="Fathom_${version}_x64.dmg" ;;
      *) die "unsupported CPU: $arch" ;;
    esac
    kind=dmg
    ;;
  *) die "unsupported OS: $os (on Windows, use install.ps1)" ;;
esac

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
say "downloading Fathom $version ($file)"
fetch "$base/$file" "$tmp/$file"

if fetch "$base/SHA256SUMS.txt" > "$tmp/SHA256SUMS.txt" 2>/dev/null; then
  expected=$(grep " $file\$" "$tmp/SHA256SUMS.txt" | cut -d' ' -f1)
  if command -v sha256sum >/dev/null 2>&1; then actual=$(sha256sum "$tmp/$file" | cut -d' ' -f1)
  else actual=$(shasum -a 256 "$tmp/$file" | cut -d' ' -f1); fi
  [ -n "$expected" ] && [ "$expected" = "$actual" ] || die "checksum mismatch for $file"
  say "checksum verified"
fi

case "$kind" in
  deb) say "installing with apt (needs sudo)"; sudo_cmd apt-get install -y "$tmp/$file" ;;
  rpm)
    say "installing the rpm (needs sudo)"
    # Fathom 0.1.0 was packaged as "fathom"; it owns the same files.
    if [ "$(rpm -q --qf '%{VERSION}' fathom 2>/dev/null)" = 0.1.0 ]; then sudo_cmd rpm -e fathom; fi
    if command -v dnf >/dev/null 2>&1; then sudo_cmd dnf install -y "$tmp/$file"
    elif command -v zypper >/dev/null 2>&1; then sudo_cmd zypper --non-interactive install --allow-unsigned-rpm "$tmp/$file"
    else sudo_cmd yum install -y "$tmp/$file"; fi
    ;;
  appimage)
    dest="$HOME/.local/bin"
    mkdir -p "$dest"
    install -m 755 "$tmp/$file" "$dest/fathom"
    say "installed to $dest/fathom (make sure $dest is on your PATH)"
    ;;
  dmg)
    mnt="$tmp/mnt"
    mkdir -p "$mnt"
    hdiutil attach -nobrowse -quiet -mountpoint "$mnt" "$tmp/$file"
    apps=/Applications
    [ -w "$apps" ] || { apps="$HOME/Applications"; mkdir -p "$apps"; }
    rm -rf "$apps/Fathom.app"
    cp -R "$mnt/Fathom.app" "$apps/"
    hdiutil detach -quiet "$mnt"
    # The app is not notarized yet; files fetched by curl are not quarantined,
    # but clear the flag in case.
    xattr -dr com.apple.quarantine "$apps/Fathom.app" 2>/dev/null || true
    say "installed to $apps/Fathom.app"
    ;;
esac
say "done. Start Fathom from your applications menu."
