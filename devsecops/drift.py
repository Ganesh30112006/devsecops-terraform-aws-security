"""Infrastructure drift detection.

Compares three views of the infrastructure without ever changing it:

1. Terraform state vs. real AWS:   `terraform plan -refresh-only` -> resource_drift
   (changes made outside Terraform: console edits, CLI scripts, deletions).
2. Terraform code vs. real AWS:    `terraform plan` -> resource_changes
   (what Terraform would have to change to make AWS match the code again).
3. Real AWS vs. security policy:   the refreshed resources are re-evaluated by
   the same OPA/Conftest policies used before deployment, so a manual change
   such as opening SSH to the internet is reported as a policy violation.

No apply is ever run and the saved plan files are deleted afterwards.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from devsecops import opa_report, paths
from devsecops.util import find_tool, read_json, run, run_id, source_metadata, utc_now, write_json

SECURITY_ATTRIBUTES = {
    "ingress", "egress", "cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6", "from_port", "to_port",
    "ip_protocol", "protocol", "policy", "assume_role_policy", "inline_policy", "managed_policy_arns", "policy_arn",
    "acl", "grant", "access_control_policy", "block_public_acls", "block_public_policy", "ignore_public_acls",
    "restrict_public_buckets", "rule", "encrypted", "kms_key_id", "sse_algorithm", "versioning_configuration",
    "map_public_ip_on_launch", "associate_public_ip_address", "public_ip", "metadata_options", "instance_type",
    "root_block_device", "ebs_block_device", "enable_key_rotation", "target_bucket", "traffic_type",
    "retention_in_days", "iam_instance_profile", "vpc_security_group_ids", "security_groups",
}

IGNORED_ATTRIBUTES = {"timeouts"}


def changed_attributes(before: dict | None, after: dict | None) -> list[dict[str, Any]]:
    before, after = before or {}, after or {}
    out = []
    for key in sorted(set(before) | set(after)):
        if key in IGNORED_ATTRIBUTES or before.get(key) == after.get(key):
            continue
        out.append({
            "attribute": key,
            "recorded_in_state": _short(before.get(key)),
            "actual_in_aws": _short(after.get(key)),
            "security_relevant": key in SECURITY_ATTRIBUTES,
        })
    return out


def _short(value: Any, limit: int = 4000) -> Any:
    text = json.dumps(value, sort_keys=True, default=str)
    return value if len(text) <= limit else text[:limit] + "…"


def _recommendation(kind: str, attrs: list[dict]) -> str:
    names = ", ".join(a["attribute"] for a in attrs[:6]) or "attributes"
    if kind == "DELETED":
        return ("The resource was deleted outside Terraform. Check AWS CloudTrail for who deleted it. "
                "To restore it, re-run the approved deployment pipeline; if the removal was intended, "
                "remove the resource from the Terraform code through a pull request.")
    if any(a["security_relevant"] for a in attrs):
        return (f"Security-relevant settings ({names}) were changed outside Terraform. Treat this as a "
                "potential security incident: review CloudTrail, then restore the declared configuration "
                "through the approved deployment pipeline. If the change is legitimate, make it in Terraform "
                "through a pull request so that it passes the security gate.")
    return (f"Settings ({names}) were changed outside Terraform. If the change is intended, update the "
            "Terraform code through a pull request; otherwise re-run the approved deployment to restore "
            "the declared configuration.")


def analyze_refresh(refresh_plan: dict) -> list[dict[str, Any]]:
    drifted = []
    for rd in refresh_plan.get("resource_drift", []) or []:
        if rd.get("mode") != "managed":
            continue
        change = rd.get("change") or {}
        after = change.get("after")
        kind = "DELETED" if after is None or change.get("actions") == ["delete"] else "MODIFIED"
        attrs = [] if kind == "DELETED" else changed_attributes(change.get("before"), after)
        security = kind == "DELETED" or any(a["security_relevant"] for a in attrs)
        drifted.append({
            "address": rd.get("address"),
            "type": rd.get("type"),
            "drift_type": kind,
            "severity": "HIGH" if security else "MEDIUM",
            "security_relevant": security,
            "changed_attributes": attrs,
            "recommended_action": _recommendation(kind, attrs),
        })
    return sorted(drifted, key=lambda d: (d["severity"] != "HIGH", d["address"]))


def analyze_config_plan(config_plan: dict | None, drifted_addresses: set[str]) -> list[dict[str, Any]]:
    pending = []
    for rc in (config_plan or {}).get("resource_changes", []) or []:
        actions = (rc.get("change") or {}).get("actions", [])
        if rc.get("mode") != "managed" or actions in (["no-op"], ["read"], []):
            continue
        action = "replace" if set(actions) == {"create", "delete"} else actions[0]
        pending.append({
            "address": rc.get("address"),
            "type": rc.get("type"),
            "action": action,
            "caused_by_drift": rc.get("address") in drifted_addresses,
            "explanation": {
                "create": "Declared in Terraform but missing in AWS; an approved apply would create it.",
                "update": "AWS differs from the Terraform code; an approved apply would update it in place.",
                "delete": "Exists in state but no longer in the code; an approved apply would delete it.",
                "replace": "AWS differs in a way that forces replacement; an approved apply would recreate it.",
            }.get(action, f"Terraform would {action} this resource."),
        })
    return pending


def _walk(module: dict):
    yield from module.get("resources", []) or []
    for child in module.get("child_modules", []) or []:
        yield from _walk(child)


def refreshed_root(refresh_plan: dict) -> dict:
    """In a refresh-only plan, prior_state holds the state as refreshed from AWS
    (planned_values is empty), i.e. the real infrastructure."""
    return ((refresh_plan.get("prior_state") or {}).get("values") or {}).get("root_module") or {}


def actual_state_policy_input(refresh_plan: dict) -> dict:
    """Plan-shaped document describing the refreshed (real) resources."""
    changes = []
    for res in _walk(refreshed_root(refresh_plan)):
        if res.get("mode") != "managed":
            continue
        changes.append({
            "address": res["address"], "mode": "managed", "type": res["type"], "name": res["name"],
            "change": {"actions": ["no-op"], "after": res.get("values") or {}, "after_unknown": {}},
        })
    return {
        "variables": refresh_plan.get("variables", {}),
        "configuration": refresh_plan.get("configuration", {}),
        "resource_changes": changes,
    }


def state_policy_input(state: dict, configuration: dict | None = None, variables: dict | None = None) -> dict:
    """Plan-shaped document from `terraform show -json` of the current state.

    The applied plan's configuration and variables are needed so that, e.g.,
    a provider region given as var.aws_region can be resolved (POL-004).
    """
    return actual_state_policy_input({"prior_state": state, "configuration": configuration or {},
                                      "variables": variables or {}})


def evaluate_live(policy_input: dict, raw: Path) -> dict | None:
    """Run the OPA policies against real resources; None when Conftest is unavailable."""
    try:
        conftest = find_tool("conftest")
    except FileNotFoundError:
        return None
    path = write_json(raw / "live_state_input.json", policy_input)
    proc = run([conftest, "test", str(path), "-p", str(paths.POLICY_DIR), "--data", str(paths.POLICY_DATA_DIR),
                "--all-namespaces", "-o", "json", "--no-color"])
    try:
        raw_out = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None
    return opa_report.parse(raw_out, policy_input, read_json(paths.POLICY_CONFIG))


def build_report(environment: str, target_dir: str, refresh_plan: dict | None, config_plan: dict | None,
                 conftest_raw: list | None, errors: list[str]) -> dict[str, Any]:
    drifted = analyze_refresh(refresh_plan) if refresh_plan else []
    pending = analyze_config_plan(config_plan, {d["address"] for d in drifted})

    posture = None
    if conftest_raw is not None and refresh_plan:
        posture = opa_report.parse(conftest_raw, actual_state_policy_input(refresh_plan), read_json(paths.POLICY_CONFIG))

    if errors:
        status = "ERROR"
    elif drifted:
        status = "DRIFT_DETECTED"
    elif pending:
        status = "PENDING_CHANGES"
    else:
        status = "IN_SYNC"

    managed = sum(r.get("mode") == "managed" for r in _walk(refreshed_root(refresh_plan or {})))
    return {
        "schema_version": 1,
        "report_type": "drift",
        "run_id": run_id(),
        "generated_at": utc_now(),
        "environment": environment,
        "target_dir": target_dir,
        "source": source_metadata(),
        "status": status,
        "errors": errors,
        "summary": {
            "managed_resources": managed,
            "drifted_resources": len(drifted),
            "deleted_outside_terraform": sum(d["drift_type"] == "DELETED" for d in drifted),
            "modified_outside_terraform": sum(d["drift_type"] == "MODIFIED" for d in drifted),
            "security_relevant_drift": sum(d["security_relevant"] for d in drifted),
            "pending_changes": len(pending),
            "policy_violations_in_aws": (posture or {}).get("summary", {}).get("violations"),
        },
        "drifted_resources": drifted,
        "pending_changes": pending,
        "actual_state_policy_evaluation": posture,
        "note": "Drift detection never applies changes. Resources created in AWS without Terraform are not "
                "visible to Terraform and are out of scope of this report.",
    }


def detect(target: Path, environment: str, backend_config: str | None = None, init: bool = True) -> dict[str, Any]:
    tf = find_tool("terraform")
    target = target.resolve()
    raw = paths.raw_dir(environment) / "drift"
    raw.mkdir(parents=True, exist_ok=True)
    env = {"TF_IN_AUTOMATION": "1", "TF_INPUT": "0"}
    errors: list[str] = []
    refresh_plan = config_plan = conftest_raw = None

    if init:
        cmd = [tf, "init", "-input=false", "-no-color"]
        if backend_config:
            cmd.append(f"-backend-config={backend_config}")
        proc = run(cmd, cwd=target, env=env)
        if proc.returncode != 0:
            errors.append("terraform init failed: " + (proc.stderr or proc.stdout)[-1500:])

    refresh_file, config_file = raw / "drift-refresh.tfplan", raw / "drift-config.tfplan"
    try:
        if not errors:
            proc = run([tf, "plan", "-refresh-only", "-detailed-exitcode", "-input=false", "-no-color",
                        "-lock=false", f"-out={refresh_file}"], cwd=target, env=env)
            if proc.returncode == 1:
                errors.append("terraform plan -refresh-only failed: " + (proc.stderr or proc.stdout)[-1500:])
            else:
                refresh_plan = json.loads(run([tf, "show", "-json", str(refresh_file)], cwd=target, env=env).stdout)
                write_json(raw / "refresh_plan.json", refresh_plan)

        if not errors:
            proc = run([tf, "plan", "-detailed-exitcode", "-input=false", "-no-color", "-lock=false",
                        f"-out={config_file}"], cwd=target, env=env)
            if proc.returncode == 1:
                errors.append("terraform plan failed: " + (proc.stderr or proc.stdout)[-1500:])
            else:
                config_plan = json.loads(run([tf, "show", "-json", str(config_file)], cwd=target, env=env).stdout)
                write_json(raw / "config_plan.json", config_plan)
    finally:
        # Saved plans could be applied; drift detection must never leave that possibility around.
        refresh_file.unlink(missing_ok=True)
        config_file.unlink(missing_ok=True)

    if refresh_plan:
        policy_input = write_json(raw / "actual_state_input.json", actual_state_policy_input(refresh_plan))
        proc = run([find_tool("conftest"), "test", str(policy_input), "-p", str(paths.POLICY_DIR),
                    "--data", str(paths.POLICY_DATA_DIR), "--all-namespaces", "-o", "json", "--no-color"])
        try:
            conftest_raw = json.loads(proc.stdout)
        except json.JSONDecodeError:
            errors.append("conftest evaluation of the actual state failed: " + proc.stderr[-1000:])

    try:
        rel = str(target.relative_to(paths.ROOT)).replace("\\", "/")
    except ValueError:
        rel = str(target)
    return build_report(environment, rel, refresh_plan, config_plan, conftest_raw, errors)


def save(report: dict) -> dict[str, Path]:
    env = report["environment"]
    latest = paths.latest_dir(env)
    md = latest / "drift_summary.md"
    out = {
        "latest": write_json(latest / "drift_report.json", report),
        "history": write_json(paths.history_dir() / f"drift-{report['run_id']}-{env}.json", report),
        "markdown": md,
    }
    md.write_text(markdown(report), encoding="utf-8")
    return out


def markdown(report: dict) -> str:
    s = report["summary"]
    icon = {"IN_SYNC": "✅", "PENDING_CHANGES": "🟡", "DRIFT_DETECTED": "🚨", "ERROR": "⚠️"}[report["status"]]
    lines = [
        "<!-- devsecops-drift-report -->",
        f"## {icon} Drift status: **{report['status']}** — `{report['environment']}`",
        "",
        f"Run `{report['run_id']}` · {report['generated_at']}",
        "",
        "| Metric | Value |", "|---|---|",
        f"| Managed resources | {s['managed_resources']} |",
        f"| Drifted (changed outside Terraform) | {s['drifted_resources']} |",
        f"| Deleted outside Terraform | {s['deleted_outside_terraform']} |",
        f"| Security-relevant drift | {s['security_relevant_drift']} |",
        f"| Pending changes to match code | {s['pending_changes']} |",
        f"| Policy violations in live AWS | {s['policy_violations_in_aws'] if s['policy_violations_in_aws'] is not None else 'n/a'} |",
    ]
    for d in report["drifted_resources"]:
        lines += ["", f"### `{d['address']}` — {d['drift_type']} ({d['severity']})"]
        for a in d["changed_attributes"]:
            flag = " 🔐" if a["security_relevant"] else ""
            lines.append(f"- `{a['attribute']}`{flag}: state `{json.dumps(a['recorded_in_state'], default=str)[:120]}` → "
                         f"AWS `{json.dumps(a['actual_in_aws'], default=str)[:120]}`")
        lines.append(f"- **Recommended action:** {d['recommended_action']}")
    posture = report.get("actual_state_policy_evaluation") or {}
    violations = [r for r in posture.get("results", []) if r["status"] == "FAIL"]
    if violations:
        lines += ["", "### Policy violations in the live infrastructure", ""] + [f"- {v['message']}" for v in violations]
    if report["errors"]:
        lines += ["", "### Errors", ""] + [f"- {e[:500]}" for e in report["errors"]]
    lines += ["", f"_{report['note']}_"]
    return "\n".join(lines) + "\n"
