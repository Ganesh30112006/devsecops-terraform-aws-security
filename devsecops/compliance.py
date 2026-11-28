"""Security score and compliance-framework view of a security report."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

SEVERITY_WEIGHT = {"CRITICAL": 10, "HIGH": 5, "MEDIUM": 3, "LOW": 1, "UNRATED": 2}


def score(report: dict) -> dict[str, Any]:
    """Severity-weighted share of passed checks (0-100) and a letter grade.

    WAIVED and SKIPPED checks are excluded. Any open CRITICAL failure caps the
    grade at D, so a high pass rate cannot hide one critical exposure.
    """
    passed = failed = 0.0
    critical_open = 0
    for f in (report.get("checkov") or {}).get("findings", []):
        w = SEVERITY_WEIGHT.get(f["severity"], 2)
        if f["status"] == "PASSED":
            passed += w
        elif f["status"] == "FAILED":
            failed += w
            critical_open += f["severity"] == "CRITICAL"
    for r in (report.get("opa") or {}).get("results", []):
        w = SEVERITY_WEIGHT.get(r.get("severity") or "HIGH", 5)
        if r["status"] == "PASS":
            passed += w
        elif r["status"] == "FAIL":
            failed += w
            critical_open += r.get("severity") == "CRITICAL"
    critical_open += sum(1 for f in (report.get("secrets") or {}).get("findings", []) if f["status"] == "FAILED")

    if passed + failed == 0:
        return {"value": None, "grade": "N/A", "critical_open": critical_open}
    value = round(100 * passed / (passed + failed), 1)
    grade = "A" if value >= 95 else "B" if value >= 85 else "C" if value >= 70 else "D" if value >= 50 else "F"
    if critical_open and grade in "ABC":
        grade = "D"
    return {"value": value, "grade": grade, "critical_open": critical_open,
            "method": "severity-weighted pass rate (CRITICAL 10, HIGH 5, MEDIUM 3, LOW 1); open CRITICAL caps grade at D"}


def _check_statuses(report: dict) -> dict[str, set[str]]:
    statuses: dict[str, set[str]] = defaultdict(set)
    for f in (report.get("checkov") or {}).get("findings", []):
        statuses[f["check_id"]].add({"PASSED": "PASS", "FAILED": "FAIL"}.get(f["status"], f["status"]))
    for p in (report.get("opa") or {}).get("policies", []):
        if p["status"] in ("PASS", "FAIL"):
            statuses[p["policy_id"]].add(p["status"])
        if p.get("resources_waived"):
            statuses[p["policy_id"]].add("WAIVED")
    return statuses


def evaluate(report: dict, mapping: dict) -> dict[str, Any]:
    statuses = _check_statuses(report)
    frameworks = []
    for key, fw in mapping["frameworks"].items():
        controls = []
        for cid, ctl in fw["controls"].items():
            seen = {c: sorted(statuses[c]) for c in ctl["checks"] if c in statuses}
            flat = {s for v in seen.values() for s in v}
            if "FAIL" in flat:
                status = "FAIL"
            elif "PASS" in flat:
                status = "PASS"
            elif flat:
                status = "WAIVED" if "WAIVED" in flat else "NOT_EVALUATED"
            else:
                status = "NOT_EVALUATED"
            controls.append({"control": cid, "title": ctl["title"], "status": status,
                             "evidence": [f"{c}: {'/'.join(s)}" for c, s in seen.items()],
                             "failing_checks": [c for c, s in seen.items() if "FAIL" in s]})
        passed = sum(c["status"] == "PASS" for c in controls)
        failed = sum(c["status"] == "FAIL" for c in controls)
        frameworks.append({
            "framework": key, "name": fw["name"], "controls": controls,
            "passed": passed, "failed": failed,
            "not_evaluated": sum(c["status"] in ("NOT_EVALUATED", "WAIVED") for c in controls),
            "coverage": round(100 * passed / (passed + failed), 1) if passed + failed else None,
        })
    return {"frameworks": frameworks,
            "disclaimer": "Indicative mapping of automated checks to controls; not a certification."}
