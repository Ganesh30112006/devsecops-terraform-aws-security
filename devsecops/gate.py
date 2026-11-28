"""Deployment security gate: APPROVED only if every mandatory check holds."""

from __future__ import annotations

from typing import Any

REQUIRED_STEPS = {"require_fmt": "fmt", "require_validate": "validate", "require_plan": "plan"}


def evaluate(report: dict[str, Any], config: dict[str, Any]) -> dict[str, Any]:
    reasons: list[str] = []
    tf_cfg = config.get("terraform", {})
    steps = report.get("terraform", {}).get("steps", {})
    for flag, step in REQUIRED_STEPS.items():
        if tf_cfg.get(flag, True) and steps.get(step) != "success":
            reasons.append(f"terraform {step} did not succeed (status: {steps.get(step, 'not run')})")

    checkov = report.get("checkov")
    if not checkov:
        reasons.append("Checkov results are missing; the gate fails closed")
    else:
        ck_cfg = config.get("checkov", {})
        blocking = set(ck_cfg.get("blocking_severities", ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNRATED"]))
        failed = [f for f in checkov["findings"] if f["status"] == "FAILED" and f["severity"] in blocking]
        if failed:
            ids = sorted({f["check_id"] for f in failed})
            reasons.append(f"Checkov: {len(failed)} blocking failed check(s): {', '.join(ids[:12])}"
                           + (" ..." if len(ids) > 12 else ""))
        if checkov["summary"]["parsing_errors"] > ck_cfg.get("max_parsing_errors", 0):
            reasons.append(f"Checkov could not parse {checkov['summary']['parsing_errors']} file(s)")

    secrets = report.get("secrets")
    if secrets and secrets["summary"]["failed"]:
        files = sorted({f["file"] for f in secrets["findings"]})
        reasons.append(f"Secrets scan: {secrets['summary']['failed']} hard-coded secret(s) in {', '.join(files[:5])}")

    opa = report.get("opa")
    if not opa:
        reasons.append("OPA/Conftest results are missing; the gate fails closed")
    else:
        enforce = set(config.get("opa", {}).get("block_on_enforcement", ["block"]))
        failing = [p for p in opa["policies"] if p["status"] == "FAIL" and p["enforcement"] in enforce]
        for p in failing:
            reasons.append(f"OPA {p['policy_id']} ({p['title']}): {p['resources_failed']} non-compliant resource(s)")

    return {"decision": "REJECTED" if reasons else "APPROVED", "reasons": reasons}
