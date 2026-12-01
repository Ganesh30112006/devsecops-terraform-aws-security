#!/usr/bin/env bash
# One-command local setup and launch for Linux / macOS (also works in GitHub Codespaces).
#   - creates .venv and installs requirements.txt
#   - downloads pinned Terraform and Conftest into .tools/ (SHA-256 verified, no sudo needed)
#   - runs the offline demo, then opens the Streamlit dashboard at http://localhost:8501
# Usage:  bash run.sh [--skip-demo]
set -euo pipefail

TF_VERSION="1.17.2"
CONFTEST_VERSION="0.71.1"
ROOT="$(cd "$(dirname "$0")" && pwd)"
TOOLS="$ROOT/.tools"
cd "$ROOT"

step() { printf '\n==> %s\n' "$1"; }
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | awk '{print $1}'; }
fetch() {  # url outfile -- retries transient GitHub CDN errors (e.g. HTTP 618)
  local n
  for n in 1 2 3 4 5; do
    curl -fsSL --connect-timeout 20 -o "$2" "$1" && return 0
    echo "    download failed (attempt $n/5), retrying: $1" >&2
    [ "$n" -lt 5 ] && sleep $((n * 3))
  done
  echo "Could not download $1" >&2; exit 1
}
fetch_verified() {  # url sums_url file
  local tmp; tmp="$(mktemp -d)"
  fetch "$1" "$tmp/$3"
  fetch "$2" "$tmp/sums.txt"
  local expected; expected="$(grep " $3\$" "$tmp/sums.txt" | awk '{print $1}')"
  [ -n "$expected" ] && [ "$expected" = "$(sha256 "$tmp/$3")" ] || { echo "Checksum mismatch for $3"; exit 1; }
  echo "    $3 downloaded, SHA-256 verified"
  DL="$tmp/$3"
}

step "Checking Python 3.10+"
PY=""
for c in python3 python; do
  if command -v "$c" >/dev/null && "$c" -c 'import sys; sys.exit(sys.version_info < (3, 10))'; then PY="$c"; break; fi
done
[ -n "$PY" ] || { echo "Python 3.10+ is required: https://www.python.org/downloads/"; exit 1; }

if [ ! -x .venv/bin/python ]; then step "Creating virtual environment (.venv)"; "$PY" -m venv .venv; fi
step "Installing Python packages (first run takes a few minutes)"
.venv/bin/python -m pip install --disable-pip-version-check -q --upgrade pip
.venv/bin/python -m pip install --disable-pip-version-check -q -r requirements.txt

OS_L="$(uname -s | tr '[:upper:]' '[:lower:]')"        # linux | darwin
OS_C="$(uname -s)"                                      # Linux | Darwin
ARCH="$(uname -m)"
case "$ARCH" in x86_64|amd64) TF_ARCH=amd64; CT_ARCH=x86_64 ;; arm64|aarch64) TF_ARCH=arm64; CT_ARCH=arm64 ;;
  *) echo "Unsupported CPU: $ARCH"; exit 1 ;; esac
mkdir -p "$TOOLS"

if [ ! -x "$TOOLS/terraform" ]; then
  step "Downloading Terraform $TF_VERSION"
  f="terraform_${TF_VERSION}_${OS_L}_${TF_ARCH}.zip"
  fetch_verified "https://releases.hashicorp.com/terraform/$TF_VERSION/$f" \
    "https://releases.hashicorp.com/terraform/$TF_VERSION/terraform_${TF_VERSION}_SHA256SUMS" "$f"
  if command -v unzip >/dev/null; then unzip -oq "$DL" terraform -d "$TOOLS"
  else .venv/bin/python -c "import sys,zipfile; zipfile.ZipFile(sys.argv[1]).extract('terraform', sys.argv[2])" "$DL" "$TOOLS"; fi
  chmod +x "$TOOLS/terraform"
fi
if [ ! -x "$TOOLS/conftest" ]; then
  step "Downloading Conftest $CONFTEST_VERSION"
  f="conftest_${CONFTEST_VERSION}_${OS_C}_${CT_ARCH}.tar.gz"
  base="https://github.com/open-policy-agent/conftest/releases/download/v$CONFTEST_VERSION"
  fetch_verified "$base/$f" "$base/checksums.txt" "$f"
  tar -xzf "$DL" -C "$TOOLS" conftest
  chmod +x "$TOOLS/conftest"
fi
export DEVSECOPS_TERRAFORM="$TOOLS/terraform" DEVSECOPS_CONFTEST="$TOOLS/conftest"
export PATH="$TOOLS:$ROOT/.venv/bin:$PATH"

step "Environment check"
.venv/bin/python -m devsecops doctor
if [ "${1:-}" != "--skip-demo" ]; then
  step "Running the offline demo (3 scenarios, about 1-3 minutes)"
  .venv/bin/python -m devsecops demo || true
fi
step "Dashboard: http://localhost:8501  (Ctrl+C to stop)"
exec .venv/bin/python -m streamlit run dashboard/app.py --server.headless true --browser.gatherUsageStats false
