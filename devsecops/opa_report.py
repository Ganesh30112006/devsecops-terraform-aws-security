"""Turn Conftest JSON output into per-policy, per-resource pass/fail results.

Conftest only reports failures (with our metadata) and an aggregate success
count. To explain *passes* as well, each policy in policy_config.json lists the
resource types it applies to; every applicable resource in the plan without a
failure for that policy is reported as passed, with the policy's pass message.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


def plan_resources(plan: dict) -> list[dict]:
    """Mirror of lib.terraform.resources in Rego: managed, not being deleted."""
    out = []
    for rc in plan.get("resource_changes", []) or []:
        change = rc.get("change") or {}
        if rc.get("mode") != "managed" or change.get("after") is None:
            continue
        if change.get("actions") == ["delete"]:
            continue
        out.append(rc)
    return out


def applicable_addresses(policy: dict, plan: dict) -> list[str]:
    resources = plan_resources(plan)
    found: set[str] = set()
    for selector in policy.get("resource_types", []):
        if selector == "provider:aws":
            providers = (plan.get("configuration") or {}).get("provider_config") or {}
            found |= {f"provider.{key}" for key, p in providers.items() if p.get("name") == "aws"}
        elif selector == "*taggable*":
            found |= {rc["address"] for rc in resources
                      if {"tags", "tags_all"} & set((rc["change"]["after"] or {}).keys())}
        elif selector == "*regional*":
            found |= {rc["address"] for rc in resources
                      if isinstance((rc["change"]["after"] or {}).get("region"), str)}
        else:
            found |= {rc["address"] for rc in resources if rc.get("type") == selector}
    return sorted(found)


def _violations(conftest_raw: list[dict]) -> tuple[list[dict], list[dict], int, int]:
    violations, warnings = [], []
    successes = exceptions = 0
    for entry in conftest_raw or []:
        namespace = entry.get("namespace")
        successes += int(entry.get("successes", 0) or 0)
        exceptions += len(entry.get("exceptions") or [])
        for failure in entry.get("failures") or []:
            meta = failure.get("metadata") or {}
            violations.append({
                "policy_id": meta.get("policy_id", "UNKNOWN"),
                "policy_title": meta.get("policy_title"),
                "namespace": namespace,
                "resource": meta.get("resource", "unknown"),
                "severity": meta.get("severity", "HIGH"),
                "enforcement": meta.get("enforcement", "block"),
                "message": failure.get("msg"),
                "remediation": meta.get("remediation"),
            })
        for warning in entry.get("warnings") or []:
            warnings.append({"namespace": namespace, "message": warning.get("msg")})
    return violations, warnings, successes, exceptions


def parse(conftest_raw: list[dict], plan: dict, policy_config: dict) -> dict[str, Any]:
    policies_cfg = policy_config["policy_config"]["policies"]
    violations, warnings, successes, exceptions = _violations(conftest_raw)

    by_policy: dict[str, list[dict]] = defaultdict(list)
    for v in violations:
        by_policy[v["policy_id"]].append(v)

    policies, results = [], []
    for pid in sorted(set(policies_cfg) | set(by_policy)):
        cfg = policies_cfg.get(pid, {})
        failed_by_resource: dict[str, list[dict]] = defaultdict(list)
        for v in by_policy.get(pid, []):
            failed_by_resource[v["resource"]].append(v)

        addresses = sorted(set(applicable_addresses(cfg, plan)) | set(failed_by_resource))
        passed = 0
        for addr in addresses:
            if addr in failed_by_resource:
                for v in failed_by_resource[addr]:
                    results.append({**v, "status": "FAIL", "policy_title": cfg.get("title", v["policy_title"])})
            else:
                passed += 1
                results.append({
                    "policy_id": pid,
                    "policy_title": cfg.get("title"),
                    "namespace": cfg.get("namespace"),
                    "resource": addr,
                    "severity": cfg.get("severity"),
                    "enforcement": cfg.get("enforcement"),
                    "status": "PASS",
                    "message": f"[{pid}] {addr}: {cfg.get('pass_message', 'compliant')}",
                    "remediation": None,
                })
        failed_resources = len(failed_by_resource)
        policies.append({
            "policy_id": pid,
            "title": cfg.get("title", pid),
            "namespace": cfg.get("namespace"),
            "severity": cfg.get("severity"),
            "enforcement": cfg.get("enforcement", "block"),
            "description": cfg.get("description"),
            "remediation": cfg.get("remediation"),
            "status": "FAIL" if failed_resources else ("PASS" if addresses else "NOT_APPLICABLE"),
            "resources_evaluated": len(addresses),
            "resources_passed": passed,
            "resources_failed": failed_resources,
            "violations": len(by_policy.get(pid, [])),
        })

    results.sort(key=lambda r: (r["status"] != "FAIL", r["policy_id"], r["resource"]))
    return {
        "summary": {
            "policies_total": len(policies),
            "policies_passed": sum(p["status"] == "PASS" for p in policies),
            "policies_failed": sum(p["status"] == "FAIL" for p in policies),
            "policies_not_applicable": sum(p["status"] == "NOT_APPLICABLE" for p in policies),
            "evaluations": sum(p["resources_evaluated"] for p in policies),
            "passed": sum(p["resources_passed"] for p in policies),
            "failed": sum(p["resources_failed"] for p in policies),
            "violations": len(violations),
            "warnings": len(warnings),
            "conftest_rule_successes": successes,
            "conftest_exceptions": exceptions,
        },
        "policies": policies,
        "results": results,
        "warnings": warnings,
    }
