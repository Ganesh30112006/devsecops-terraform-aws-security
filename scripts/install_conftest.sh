#!/usr/bin/env bash
# Installs a pinned Conftest release (Linux/macOS) into ~/.local/bin and
# verifies its SHA-256 checksum against the release's checksums.txt.
set -euo pipefail

VERSION="${1:-${CONFTEST_VERSION:-0.71.1}}"
OS="$(uname -s)"          # Linux | Darwin
ARCH="$(uname -m)"        # x86_64 | arm64 | aarch64
[ "$ARCH" = "aarch64" ] && ARCH="arm64"
FILE="conftest_${VERSION}_${OS}_${ARCH}.tar.gz"
BASE="https://github.com/open-policy-agent/conftest/releases/download/v${VERSION}"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
curl -fsSL -o "$tmp/$FILE" "$BASE/$FILE"
curl -fsSL -o "$tmp/checksums.txt" "$BASE/checksums.txt"
(cd "$tmp" && grep " ${FILE}\$" checksums.txt | sha256sum -c -)

mkdir -p "$HOME/.local/bin"
tar -xzf "$tmp/$FILE" -C "$tmp" conftest
install -m 0755 "$tmp/conftest" "$HOME/.local/bin/conftest"
echo "$HOME/.local/bin" >> "${GITHUB_PATH:-/dev/null}"
"$HOME/.local/bin/conftest" --version
