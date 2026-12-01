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
# GitHub's release-asset CDN occasionally returns transient non-standard
# errors (e.g. HTTP 618), so retry any failure. The checksum check below
# still guards integrity. A plain loop works with any curl version.
fetch() {  # url outfile
  local n
  for n in 1 2 3 4 5; do
    curl -fsSL --connect-timeout 20 -o "$2" "$1" && return 0
    echo "Download failed (attempt $n/5): $1" >&2
    [ "$n" -lt 5 ] && sleep $((n * 3))
  done
  return 1
}
fetch "$BASE/$FILE" "$tmp/$FILE"
fetch "$BASE/checksums.txt" "$tmp/checksums.txt"
(cd "$tmp" && grep " ${FILE}\$" checksums.txt | sha256sum -c -)

mkdir -p "$HOME/.local/bin"
tar -xzf "$tmp/$FILE" -C "$tmp" conftest
install -m 0755 "$tmp/conftest" "$HOME/.local/bin/conftest"
echo "$HOME/.local/bin" >> "${GITHUB_PATH:-/dev/null}"
"$HOME/.local/bin/conftest" --version
