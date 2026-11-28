"""`doctor` (environment check) and `demo` (all scenarios in one command)."""

from __future__ import annotations

import importlib.util
import os
import re
import shutil
import sys

from devsecops import paths

HINTS = {
    "terraform": "https://developer.hashicorp.com/terraform/install  (Windows: winget install Hashicorp.Terraform)",
    "conftest": "https://www.conftest.dev/install/  (Windows: scoop install conftest; Linux: bash scripts/install_conftest.sh)",
    "checkov": "pip install -r requirements.txt",
    "git": "https://git-scm.com/downloads",
    "gh": "https://cli.github.com/  (only needed for scripts/fetch_ci_reports.py)",
}


def _version(cmd: list[str]) -> str | None:
    from devsecops.util import run
    try:
        proc = run(cmd, echo=False, timeout=120)
    except (OSError, Exception):
        return None
    m = re.search(r"\d+\.\d+\.\d+", proc.stdout + proc.stderr)
    return m.group(0) if proc.returncode == 0 and m else None


def _tool(name: str) -> str | None:
    return os.environ.get(f"DEVSECOPS_{name.upper()}") or shutil.which(name)


def run() -> int:
    rows: list[tuple[str, bool, str, bool]] = []  # name, ok, detail, required
    py_ok = sys.version_info >= (3, 10)
    rows.append(("python >= 3.10", py_ok, sys.version.split()[0], True))
    for name, args in (("terraform", ["version"]), ("conftest", ["--version"])):
        path = _tool(name)
        ver = _version([path, *args]) if path else None
        rows.append((name, bool(ver), ver or f"missing - {HINTS[name]}", True))
    has_checkov = importlib.util.find_spec("checkov") is not None or shutil.which("checkov")
    rows.append(("checkov", bool(has_checkov), "installed" if has_checkov else f"missing - {HINTS['checkov']}", True))
    has_streamlit = importlib.util.find_spec("streamlit") is not None
    rows.append(("streamlit (dashboard)", has_streamlit, "installed" if has_streamlit else "pip install -r requirements.txt", False))
    for name in ("git", "gh"):
        rows.append((name, bool(shutil.which(name)), "found" if shutil.which(name) else f"optional - {HINTS[name]}", False))
    aws = any(os.environ.get(k) for k in ("AWS_ACCESS_KEY_ID", "AWS_PROFILE")) or \
        os.path.exists(os.path.expanduser("~/.aws/credentials")) or os.path.exists(os.path.expanduser("~/.aws/config"))
    rows.append(("AWS credentials", aws, "configured" if aws else "optional - only for non-offline scans and drift", False))
    for f in (paths.POLICY_CONFIG, paths.GATE_CONFIG, paths.EXCEPTIONS, paths.COMPLIANCE_MAP):
        rows.append((f"config {f.name}", f.exists(), "present" if f.exists() else "missing", True))

    print("DevSecOps environment check\n")
    for name, ok, detail, required in rows:
        mark = "OK  " if ok else ("FAIL" if required else "warn")
        print(f"  [{mark}] {name:<26} {detail}")
    missing = [n for n, ok, _, req in rows if req and not ok]
    print("\nReady: run `python -m devsecops demo`." if not missing else f"\nFix the required items: {', '.join(missing)}")
    return 1 if missing else 0


# (title, directory, report label, var files, expected decision)
SCENARIOS = [
    ("Secure stack", "secure", "secure", [], "APPROVED"),
    ("Deliberately insecure stack", "insecure", "insecure", [], "REJECTED"),
    ("Secure stack + insecure change", "secure", "secure-insecure-change",
     [str(paths.ROOT / "examples" / "insecure-change.tfvars")], "REJECTED"),
]


def demo() -> int:
    from devsecops import report as report_mod, scanner

    if run() != 0:
        return 1
    results = []
    for title, directory, label, var_files, expected in SCENARIOS:
        print(f"\n=== {title} ===")
        rep = scanner.scan(paths.ENVIRONMENTS_DIR / directory, label, offline=True, var_files=var_files)
        report_mod.save(rep)
        failed_policies = [p["policy_id"] for p in rep["opa"]["policies"] if p["status"] == "FAIL"] if rep.get("opa") else ["n/a"]
        results.append((title, rep["gate"]["decision"], expected, rep["score"], rep["summary"], failed_policies))

    print("\n" + "=" * 96)
    print(f"{'Scenario':<34}{'Gate':<10}{'Expected':<10}{'Score':<12}{'Failed checks':<15}Failed policies")
    print("-" * 96)
    ok = True
    for title, decision, expected, score, s, pols in results:
        ok &= decision == expected
        print(f"{title:<34}{decision:<10}{expected:<10}{str(score['value']) + ' (' + score['grade'] + ')':<12}"
              f"{s['failed_checks']:<15}{', '.join(pols) or '-'}")
    print("=" * 96)
    print("All scenarios behaved as expected." if ok else "Some scenarios did NOT behave as expected!")
    print("Open the dashboard with:  streamlit run dashboard/app.py")
    return 0 if ok else 1
