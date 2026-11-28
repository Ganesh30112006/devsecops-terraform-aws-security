"""Normalise Checkov JSON output into findings with severity and remediation."""

from __future__ import annotations

from collections import Counter
from typing import Any

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNRATED"]

_STATUS_KEYS = {"passed_checks": "PASSED", "failed_checks": "FAILED", "skipped_checks": "SKIPPED"}


def _blocks(raw: Any) -> list[dict]:
    """Checkov emits one object per framework, or a list when several ran."""
    if isinstance(raw, list):
        return [b for b in raw if isinstance(b, dict)]
    if isinstance(raw, dict):
        return [raw]
    return []


def parse(raw: Any, severity_map: dict[str, list[str]] | None = None) -> dict[str, Any]:
    severity_map = severity_map or {}
    findings: list[dict[str, Any]] = []
    totals = Counter()
    version = None
    resource_count = 0

    for block in _blocks(raw):
        # With no scannable resources Checkov prints only a bare summary.
        summary = block.get("summary", block if "passed" in block else {})
        version = summary.get("checkov_version", version)
        resource_count += int(summary.get("resource_count", 0) or 0)
        totals["parsing_errors"] += int(summary.get("parsing_errors", 0) or 0)

        for key, status in _STATUS_KEYS.items():
            for item in block.get("results", {}).get(key, []) or []:
                findings.append(_finding(item, status, severity_map))

    for f in findings:
        totals[f["status"].lower()] += 1

    failed_by_severity = Counter(f["severity"] for f in findings if f["status"] == "FAILED")
    return {
        "summary": {
            "total": totals["passed"] + totals["failed"] + totals["skipped"],
            "passed": totals["passed"],
            "failed": totals["failed"],
            "skipped": totals["skipped"],
            "parsing_errors": totals["parsing_errors"],
            "resource_count": resource_count,
            "checkov_version": version,
            "failed_by_severity": {s: failed_by_severity.get(s, 0) for s in SEVERITY_ORDER},
        },
        "findings": sorted(findings, key=_sort_key),
    }


def _finding(item: dict, status: str, severity_map: dict[str, list[str]]) -> dict[str, Any]:
    check_id = item.get("check_id", "UNKNOWN")
    mapped = severity_map.get(check_id)
    if item.get("severity"):
        severity, source = str(item["severity"]).upper(), "checkov"
    elif mapped:
        severity, source = mapped[0], "project-map"
    else:
        severity, source = "UNRATED", "none"
    lines = item.get("file_line_range") or []
    result = item.get("check_result") or {}
    return {
        "check_id": check_id,
        "check_name": item.get("check_name"),
        "status": status,
        "severity": severity,
        "severity_source": source,
        "resource": item.get("resource"),
        "file": (item.get("repo_file_path") or item.get("file_path") or "").lstrip("/\\"),
        "lines": f"{lines[0]}-{lines[1]}" if len(lines) == 2 else None,
        "guideline": item.get("guideline"),
        "remediation": mapped[1] if mapped and len(mapped) > 1 else None,
        "evaluated_keys": result.get("evaluated_keys"),
        "suppress_comment": result.get("suppress_comment"),
    }


def _sort_key(f: dict) -> tuple:
    status_rank = {"FAILED": 0, "SKIPPED": 1, "PASSED": 2}[f["status"]]
    return (status_rank, SEVERITY_ORDER.index(f["severity"]), f["check_id"], f["resource"] or "")
