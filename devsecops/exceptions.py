"""Time-limited policy exceptions (waivers).

A failed Checkov check or OPA violation that matches an ACTIVE exception is
reported as WAIVED instead of FAILED and does not block the gate. Exceptions
must name an approver and a justification and expire within `max_days`;
expired or malformed entries never waive anything and are surfaced in the
report so they get cleaned up.
"""

from __future__ import annotations

from collections import Counter
from datetime import date, timedelta
from fnmatch import fnmatchcase
from typing import Any

REQUIRED = ("id", "resource", "justification", "approved_by", "expires")


def validate(entries: list[dict], today: date, max_days: int = 90) -> list[dict[str, Any]]:
    out = []
    for e in entries or []:
        problems = [f"missing '{k}'" for k in REQUIRED if not str(e.get(k, "")).strip()]
        if bool(e.get("policy_id")) == bool(e.get("check_id")):
            problems.append("set exactly one of 'policy_id' or 'check_id'")
        status = "ACTIVE"
        expires = None
        try:
            expires = date.fromisoformat(str(e.get("expires")))
        except ValueError:
            problems.append("'expires' must be YYYY-MM-DD")
        if expires:
            if expires < today:
                status = "EXPIRED"
            elif expires > today + timedelta(days=max_days):
                problems.append(f"expires more than {max_days} days ahead")
        if problems:
            status = "INVALID"
        out.append({**e, "status": status, "problems": problems, "matched": 0})
    return out


def _match(exc: dict, check: str, resource: str | None) -> bool:
    return exc["status"] == "ACTIVE" and (exc.get("policy_id") or exc.get("check_id")) == check \
        and fnmatchcase(resource or "", exc["resource"])


def apply(checkov: dict | None, opa: dict | None, exceptions: list[dict]) -> None:
    """Mark matching failures as WAIVED in place and recompute the summaries."""
    if checkov:
        for f in checkov["findings"]:
            if f["status"] != "FAILED":
                continue
            for exc in exceptions:
                if _match(exc, f["check_id"], f["resource"]):
                    f["status"], f["waiver"] = "WAIVED", exc["id"]
                    exc["matched"] += 1
                    break
        s = checkov["summary"]
        s["waived"] = sum(f["status"] == "WAIVED" for f in checkov["findings"])
        s["failed"] = sum(f["status"] == "FAILED" for f in checkov["findings"])
        sev = Counter(f["severity"] for f in checkov["findings"] if f["status"] == "FAILED")
        s["failed_by_severity"] = {k: sev.get(k, 0) for k in s["failed_by_severity"]}

    if opa:
        for r in opa["results"]:
            if r["status"] != "FAIL":
                continue
            for exc in exceptions:
                if _match(exc, r["policy_id"], r["resource"]):
                    r["status"], r["waiver"] = "WAIVED", exc["id"]
                    exc["matched"] += 1
                    break
        for p in opa["policies"]:
            mine = [r for r in opa["results"] if r["policy_id"] == p["policy_id"]]
            failed = {r["resource"] for r in mine if r["status"] == "FAIL"}
            waived = {r["resource"] for r in mine if r["status"] == "WAIVED"} - failed
            p["resources_failed"], p["resources_waived"] = len(failed), len(waived)
            if failed:
                p["status"] = "FAIL"
            elif p["resources_evaluated"]:
                p["status"] = "PASS"
        s = opa["summary"]
        s["policies_passed"] = sum(p["status"] == "PASS" for p in opa["policies"])
        s["policies_failed"] = sum(p["status"] == "FAIL" for p in opa["policies"])
        s["failed"] = sum(p["resources_failed"] for p in opa["policies"])
        s["waived"] = sum(p["resources_waived"] for p in opa["policies"])
