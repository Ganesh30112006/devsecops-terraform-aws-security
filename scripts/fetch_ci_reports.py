"""Download security, drift and deployment reports from GitHub Actions runs
into reports/history so the dashboard shows pipeline history.

Requires the GitHub CLI (`gh auth login`). Run from the repository root:

    python scripts/fetch_ci_reports.py --limit 30
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ["devsecops-pipeline.yml", "drift-detection.yml"]
PATTERNS = ["security-report-*", "drift-report-*", "deployment-record-*"]
REPORT_FILE = re.compile(r"^(scan|drift|deployment)-.+\.json$")


def gh(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["gh", *args], capture_output=True, text=True, cwd=ROOT)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--limit", type=int, default=20, help="runs per workflow to fetch (default 20)")
    parser.add_argument("--repo", help="owner/name (default: the current repository)")
    parser.add_argument("--dest", default=str(ROOT / "reports" / "history"))
    args = parser.parse_args()

    if not shutil.which("gh"):
        print("GitHub CLI 'gh' is not installed: https://cli.github.com/", file=sys.stderr)
        return 1
    repo = ["--repo", args.repo] if args.repo else []
    dest = Path(args.dest)
    dest.mkdir(parents=True, exist_ok=True)
    copied = 0

    for workflow in WORKFLOWS:
        listing = gh("run", "list", "--workflow", workflow, "--limit", str(args.limit),
                     "--json", "databaseId,status", *repo)
        if listing.returncode != 0:
            print(f"Skipping {workflow}: {listing.stderr.strip()}")
            continue
        for run in json.loads(listing.stdout or "[]"):
            if run["status"] != "completed":
                continue
            with tempfile.TemporaryDirectory() as tmp:
                cmd = ["run", "download", str(run["databaseId"]), "--dir", tmp, *repo]
                for pattern in PATTERNS:
                    cmd += ["--pattern", pattern]
                if gh(*cmd).returncode != 0:
                    continue  # run has no matching artifacts (or they expired)
                for path in Path(tmp).rglob("*.json"):
                    if REPORT_FILE.match(path.name) and not (dest / path.name).exists():
                        shutil.copy2(path, dest / path.name)
                        copied += 1
    print(f"Copied {copied} new report(s) into {dest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
