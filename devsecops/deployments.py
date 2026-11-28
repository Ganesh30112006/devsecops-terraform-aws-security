"""Deployment records: approved and applied, failed, or blocked by the gate."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from devsecops import drift, inventory, paths
from devsecops.util import read_json, run_id, source_metadata, utc_now, write_json

STATUSES = {"SUCCEEDED", "FAILED", "BLOCKED"}


def record(environment: str, status: str, security_report: Path | None = None,
           state_json: Path | None = None, outputs_json: Path | None = None, note: str | None = None,
           plan_json: Path | None = None) -> dict[str, Any]:
    status = status.upper()
    if status not in STATUSES:
        raise ValueError(f"status must be one of {sorted(STATUSES)}")

    scan = read_json(security_report) if security_report and Path(security_report).exists() else None
    state = read_json(state_json) if state_json and Path(state_json).exists() else None
    outputs = read_json(outputs_json) if outputs_json and Path(outputs_json).exists() else {}
    # The applied plan's configuration lets the policies link companion resources
    # (e.g. an encryption configuration to its bucket) by Terraform reference.
    plan = read_json(plan_json) if plan_json and Path(plan_json).exists() else {}

    verification = None
    if state and status == "SUCCEEDED":
        posture = drift.evaluate_live(drift.state_policy_input(state, plan.get("configuration"), plan.get("variables")),
                                    paths.raw_dir(environment))
        if posture:
            violations = [r for r in posture["results"] if r["status"] == "FAIL"]
            verification = {
                "status": "FAIL" if violations else "PASS",
                "resources_checked": len({r["resource"] for r in posture["results"]}),
                "policies": {p["policy_id"]: p["status"] for p in posture["policies"]},
                "violations": violations,
            }

    return {
        "schema_version": 1,
        "report_type": "deployment",
        "run_id": run_id(),
        "generated_at": utc_now(),
        "environment": environment,
        "status": status,
        "note": note,
        "source": source_metadata(),
        "security_scan": {
            "run_id": scan.get("run_id"),
            "gate_decision": scan.get("gate", {}).get("decision"),
            "gate_reasons": scan.get("gate", {}).get("reasons", []),
            "failed_checks": scan.get("summary", {}).get("failed_checks"),
        } if scan else None,
        # Outputs are recorded without values marked sensitive by Terraform.
        "outputs": {k: v.get("value") for k, v in outputs.items() if isinstance(v, dict) and not v.get("sensitive")},
        "resources": inventory.from_state(state) if state else [],
        "post_deploy_verification": verification,
    }


def save(rec: dict) -> dict[str, Path]:
    env = rec["environment"]
    return {
        "latest": write_json(paths.latest_dir(env) / "deployment.json", rec),
        "history": write_json(paths.history_dir() / f"deployment-{rec['run_id']}-{env}.json", rec),
    }
