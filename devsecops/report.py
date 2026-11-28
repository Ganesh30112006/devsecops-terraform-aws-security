"""Build, store and summarise the unified security report."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from datetime import date

from devsecops import checkov_report, compliance, exceptions, gate, inventory, opa_report, paths
from devsecops.util import read_json, run_id, source_metadata, utc_now, write_json

SCHEMA_VERSION = 1


def plan_mode(plan: dict | None) -> str:
    if not plan:
        return "none"
    offline = ((plan.get("variables") or {}).get("offline_plan") or {}).get("value")
    # Values set through TF_VAR_* environment variables are recorded as strings.
    return "offline" if str(offline).lower() == "true" else "aws"


def build(environment: str, target_dir: str, steps: dict[str, str], plan: dict | None,
          checkov_raw: Any | None, conftest_raw: list | None, secrets_raw: Any | None = None,
          plan_sha256: str | None = None, today: date | None = None) -> dict[str, Any]:
    severity_map = read_json(paths.SEVERITY_MAP)["checks"]
    policy_config = read_json(paths.POLICY_CONFIG)

    checkov = checkov_report.parse(checkov_raw, severity_map) if checkov_raw is not None else None
    opa = opa_report.parse(conftest_raw, plan, policy_config) if conftest_raw is not None and plan else None

    exc_cfg = read_json(paths.EXCEPTIONS) if paths.EXCEPTIONS.exists() else {"exceptions": []}
    waivers = exceptions.validate(exc_cfg.get("exceptions", []), today or date.today(), exc_cfg.get("max_days", 90))
    exceptions.apply(checkov, opa, waivers)

    secrets = None
    if secrets_raw is not None:
        parsed = checkov_report.parse(secrets_raw, {})
        secrets = {"summary": parsed["summary"],
                   "findings": [f for f in parsed["findings"] if f["status"] == "FAILED"]}

    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "report_type": "security_scan",
        "run_id": run_id(),
        "generated_at": utc_now(),
        "environment": environment,
        "target_dir": target_dir,
        "source": source_metadata(),
        "terraform": {
            "steps": steps,
            "plan_mode": plan_mode(plan),
            "terraform_version": (plan or {}).get("terraform_version"),
            "resource_changes": _count_actions(plan),
            "plan_sha256": plan_sha256,
        },
        "settings": policy_config["policy_config"]["settings"],
        "checkov": checkov,
        "opa": opa,
        "secrets": secrets,
        "exceptions": waivers,
        "inventory": inventory.from_plan(plan) if plan else [],
    }
    report["summary"] = _overall(report)
    report["score"] = compliance.score(report)
    report["compliance"] = compliance.evaluate(report, read_json(paths.COMPLIANCE_MAP))
    report["gate"] = gate.evaluate(report, read_json(paths.GATE_CONFIG))
    report["summary"]["status"] = "PASS" if report["gate"]["decision"] == "APPROVED" else "FAIL"
    return report


def _count_actions(plan: dict | None) -> dict[str, int]:
    counts = {"create": 0, "update": 0, "delete": 0, "replace": 0, "no-op": 0}
    for rc in (plan or {}).get("resource_changes", []) or []:
        actions = rc.get("change", {}).get("actions", [])
        if set(actions) == {"create", "delete"}:
            counts["replace"] += 1
        elif actions and actions[0] in counts:
            counts[actions[0]] += 1
    return counts


def _overall(report: dict) -> dict[str, Any]:
    ck = (report.get("checkov") or {}).get("summary", {})
    op = (report.get("opa") or {}).get("summary", {})
    passed = ck.get("passed", 0) + op.get("passed", 0)
    failed = ck.get("failed", 0) + op.get("failed", 0)
    return {
        "total_checks": passed + failed,
        "passed_checks": passed,
        "failed_checks": failed,
        "skipped_checks": ck.get("skipped", 0),
        "waived_checks": ck.get("waived", 0) + op.get("waived", 0),
        "secrets_found": ((report.get("secrets") or {}).get("summary") or {}).get("failed", 0),
        "checkov_failed": ck.get("failed", 0),
        "opa_failed_resources": op.get("failed", 0),
        "opa_policies_failed": op.get("policies_failed", 0),
        "pass_rate": round(100.0 * passed / (passed + failed), 1) if (passed + failed) else None,
    }


def save(report: dict) -> dict[str, Path]:
    env = report["environment"]
    latest = paths.latest_dir(env)
    out = {
        "latest": write_json(latest / "security_report.json", report),
        "history": write_json(paths.history_dir() / f"scan-{report['run_id']}-{env}.json", report),
    }
    md = latest / "summary.md"
    md.write_text(markdown(report), encoding="utf-8")
    out["markdown"] = md
    return out


def markdown(report: dict) -> str:
    g, s = report["gate"], report["summary"]
    icon = "✅" if g["decision"] == "APPROVED" else "❌"
    lines = [
        "<!-- devsecops-security-report -->",
        f"## {icon} Security gate: **{g['decision']}** — `{report['environment']}`",
        "",
        f"Plan mode: `{report['terraform']['plan_mode']}` · Run `{report['run_id']}` · {report['generated_at']}",
        "",
        f"**Security score: {report['score']['value']} / 100 (grade {report['score']['grade']})**"
        + (f" · plan SHA-256 `{report['terraform']['plan_sha256'][:16]}…`" if report['terraform'].get('plan_sha256') else ""),
        "",
        "| Terraform step | Result |", "|---|---|",
    ]
    lines += [f"| {k} | {_badge(v)} |" for k, v in report["terraform"]["steps"].items()]
    lines += [
        "",
        "| Check | Total | Passed | Failed | Skipped |", "|---|---|---|---|---|",
    ]
    ck = (report.get("checkov") or {}).get("summary")
    if ck:
        lines.append(f"| Checkov (static IaC scan) | {ck['total']} | {ck['passed']} | {ck['failed']} | {ck['skipped']} |")
    op = (report.get("opa") or {}).get("summary")
    if op:
        lines.append(f"| OPA/Conftest (resource evaluations) | {op['evaluations']} | {op['passed']} | {op['failed']} | – |")
    lines.append(f"| **Overall** | **{s['total_checks']}** | **{s['passed_checks']}** | **{s['failed_checks']}** | {s['skipped_checks']} |")

    if report.get("opa"):
        lines += ["", "### Policy-as-Code results", "", "| Policy | Severity | Status | Failed resources |", "|---|---|---|---|"]
        for p in report["opa"]["policies"]:
            mark = {"PASS": "✅ PASS", "FAIL": "❌ FAIL"}.get(p["status"], "➖ N/A")
            lines.append(f"| {p['policy_id']} {p['title']} | {p['severity']} | {mark} | {p['resources_failed']} |")

    if report.get("compliance"):
        lines += ["", "| Framework | Controls passed | Failed | Not evaluated |", "|---|---|---|---|"]
        for fw in report["compliance"]["frameworks"]:
            lines.append(f"| {fw['name']} | {fw['passed']} | {fw['failed']} | {fw['not_evaluated']} |")

    if s.get("secrets_found"):
        lines += ["", f"🔑 **{s['secrets_found']} hard-coded secret(s) found** — see the report."]
    active = [e for e in report.get("exceptions", []) if e["status"] == "ACTIVE" and e["matched"]]
    stale = [e for e in report.get("exceptions", []) if e["status"] != "ACTIVE"]
    if active:
        lines += ["", "### Active exceptions (waived findings)", ""] + [
            f"- `{e['id']}` {e.get('policy_id') or e.get('check_id')} on `{e['resource']}` — {e['justification']} "
            f"(approved by {e['approved_by']}, expires {e['expires']})" for e in active]
    if stale:
        lines += ["", "### Exceptions that no longer apply", ""] + [
            f"- `{e.get('id')}`: {e['status']} {'; '.join(e['problems'])}" for e in stale]

    if g["reasons"]:
        lines += ["", "### Why the deployment is blocked", ""] + [f"- {r}" for r in g["reasons"]]

    failed = [f for f in (report.get("checkov") or {}).get("findings", []) if f["status"] == "FAILED"]
    if failed:
        lines += ["", f"<details><summary>Checkov failed checks ({len(failed)})</summary>", "",
                  "| Severity | Check | Resource | Fix |", "|---|---|---|---|"]
        for f in failed[:50]:
            lines.append(f"| {f['severity']} | {f['check_id']} {f['check_name']} | `{f['resource']}` | {f['remediation'] or f['guideline'] or ''} |")
        lines += ["", "</details>"]

    violations = [r for r in (report.get("opa") or {}).get("results", []) if r["status"] == "FAIL"]
    if violations:
        lines += ["", f"<details><summary>OPA policy violations ({len(violations)})</summary>", ""]
        lines += [f"- {v['message']}" for v in violations[:60]]
        lines += ["", "</details>"]
    return "\n".join(lines) + "\n"


def _badge(status: str) -> str:
    return {"success": "✅ success", "failure": "❌ failure", "skipped": "⏭ skipped"}.get(status, f"❔ {status}")
