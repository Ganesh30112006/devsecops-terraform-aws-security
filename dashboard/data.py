"""Loads the reports written by the devsecops package. No data is invented:
every number shown on the dashboard comes from a JSON report on disk."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pandas as pd

ROOT = Path(__file__).resolve().parent.parent


def default_reports_dir() -> Path:
    return Path(os.environ.get("DEVSECOPS_REPORTS_DIR", ROOT / "reports"))


@dataclass
class Reports:
    directory: Path
    scans: list[dict] = field(default_factory=list)
    drifts: list[dict] = field(default_factory=list)
    deployments: list[dict] = field(default_factory=list)
    unreadable: list[str] = field(default_factory=list)

    @property
    def empty(self) -> bool:
        return not (self.scans or self.drifts or self.deployments)

    def environments(self) -> list[str]:
        envs = {r["environment"] for r in self.scans + self.drifts + self.deployments}
        # the deployable environment first
        return sorted(envs, key=lambda e: (e != "secure", e))

    def latest(self, kind: str, environment: str) -> dict | None:
        items = [r for r in getattr(self, kind) if r["environment"] == environment]
        return items[-1] if items else None


def load(directory: Path) -> Reports:
    """Read every report under <directory>/history, de-duplicated by run_id."""
    reports = Reports(directory=directory)
    seen: set[str] = set()
    history = directory / "history"
    files = sorted(history.glob("*.json")) if history.is_dir() else []
    for path in files:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            reports.unreadable.append(path.name)
            continue
        if not isinstance(data, dict) or data.get("run_id") in seen:
            continue
        seen.add(data.get("run_id"))
        bucket = {"security_scan": reports.scans, "drift": reports.drifts, "deployment": reports.deployments}
        target = bucket.get(data.get("report_type"))
        if target is not None:
            target.append(data)
    for items in (reports.scans, reports.drifts, reports.deployments):
        items.sort(key=lambda r: r.get("generated_at", ""))
    return reports


def tools_available() -> bool:
    """True when the scanners needed for a local scan are installed."""
    import importlib.util
    import shutil

    def have(name: str) -> bool:
        return bool(os.environ.get(f"DEVSECOPS_{name.upper()}") or shutil.which(name))
    return have("terraform") and have("conftest") and importlib.util.find_spec("checkov") is not None


def scannable_environments() -> list[str]:
    envs = ROOT / "terraform" / "environments"
    return sorted((p.name for p in envs.iterdir() if p.is_dir()), key=lambda e: (e != "secure", e))


def run_scan(environment: str, reports_dir: Path) -> tuple[bool, str]:
    """Run an offline scan in a subprocess: the same command a user would type."""
    import subprocess
    import sys
    env = {**os.environ, "DEVSECOPS_REPORTS_DIR": str(reports_dir)}
    proc = subprocess.run([sys.executable, "-m", "devsecops", "scan", "--env", environment, "--offline", "--no-fail"],
                          cwd=ROOT, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace")
    return proc.returncode == 0, proc.stdout + proc.stderr


def fingerprint(directory: Path) -> tuple:
    """Cache key that changes whenever a report file is added or modified."""
    history = directory / "history"
    if not history.is_dir():
        return ()
    return tuple(sorted((p.name, p.stat().st_mtime_ns) for p in history.glob("*.json")))


def _when(r: dict) -> pd.Timestamp:
    return pd.to_datetime(r.get("generated_at"), utc=True)


def _src(r: dict, key: str) -> Any:
    return (r.get("source") or {}).get(key)


def scan_history(scans: list[dict]) -> pd.DataFrame:
    rows = []
    for r in scans:
        s, ck, op = r.get("summary", {}), (r.get("checkov") or {}).get("summary", {}), (r.get("opa") or {}).get("summary", {})
        rows.append({
            "time": _when(r), "environment": r["environment"], "decision": r.get("gate", {}).get("decision"),
            "total": s.get("total_checks"), "passed": s.get("passed_checks"), "failed": s.get("failed_checks"),
            "skipped": s.get("skipped_checks"), "checkov_failed": ck.get("failed"),
            "opa_failed": op.get("failed"), "policies_failed": op.get("policies_failed"),
            "plan_mode": r.get("terraform", {}).get("plan_mode"), "source": _src(r, "type"),
            "score": (r.get("score") or {}).get("value"), "grade": (r.get("score") or {}).get("grade"),
            "event": _src(r, "event"), "branch": _src(r, "branch"), "commit": (_src(r, "commit") or "")[:8],
            "actor": _src(r, "actor"), "run": _src(r, "run_url"), "run_id": r["run_id"],
        })
    return pd.DataFrame(rows)


def checkov_findings(scan: dict) -> pd.DataFrame:
    return pd.DataFrame((scan.get("checkov") or {}).get("findings", []))


def opa_policies(scan: dict) -> pd.DataFrame:
    return pd.DataFrame((scan.get("opa") or {}).get("policies", []))


def opa_results(scan: dict) -> pd.DataFrame:
    return pd.DataFrame((scan.get("opa") or {}).get("results", []))


def deployment_history(deployments: list[dict]) -> pd.DataFrame:
    rows = []
    for d in deployments:
        sec = d.get("security_scan") or {}
        rows.append({
            "time": _when(d), "environment": d["environment"], "status": d.get("status"),
            "gate_decision": sec.get("gate_decision"), "resources": len(d.get("resources") or []),
            "commit": (_src(d, "commit") or "")[:8], "actor": _src(d, "actor"), "event": _src(d, "event"),
            "note": d.get("note"), "run": _src(d, "run_url"), "run_id": d["run_id"],
        })
    return pd.DataFrame(rows)


def drift_history(drifts: list[dict]) -> pd.DataFrame:
    rows = []
    for d in drifts:
        s = d.get("summary", {})
        rows.append({
            "time": _when(d), "environment": d["environment"], "status": d.get("status"),
            "drifted": s.get("drifted_resources"), "deleted": s.get("deleted_outside_terraform"),
            "security_relevant": s.get("security_relevant_drift"), "pending_changes": s.get("pending_changes"),
            "live_policy_violations": s.get("policy_violations_in_aws"), "managed": s.get("managed_resources"),
            "trigger": _src(d, "event"), "run": _src(d, "run_url"), "run_id": d["run_id"],
        })
    return pd.DataFrame(rows)


def inventory(scan: dict | None, deployment: dict | None) -> tuple[pd.DataFrame, str]:
    """Deployed resources (from state) when a deployment exists, else the planned ones."""
    if deployment and deployment.get("resources"):
        items, origin = deployment["resources"], f"Terraform state after deployment {deployment['run_id']}"
    elif scan and scan.get("inventory"):
        items, origin = scan["inventory"], f"Terraform plan of scan {scan['run_id']} (not yet deployed)"
    else:
        return pd.DataFrame(), "no data"
    rows = [{
        "address": i["address"], "type": i["type"], "region": i.get("region"),
        "action": ", ".join(i.get("actions") or []),
        "attributes": ", ".join(f"{k}={v}" for k, v in (i.get("attributes") or {}).items()),
        "tags": ", ".join(f"{k}={v}" for k, v in sorted((i.get("tags") or {}).items())),
    } for i in items]
    return pd.DataFrame(rows), origin
