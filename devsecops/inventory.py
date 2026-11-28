"""Resource inventory from a Terraform plan or state (terraform show -json)."""

from __future__ import annotations

from typing import Any, Iterable

KEY_ATTRIBUTES = [
    "bucket", "name", "instance_type", "ami", "cidr_block", "cidr_ipv4", "availability_zone",
    "subnet_id", "vpc_id", "from_port", "to_port", "sse_algorithm", "traffic_type",
    "retention_in_days", "policy_arn", "id", "arn", "private_ip", "public_ip",
]


def _summary(values: dict | None) -> dict[str, Any]:
    values = values or {}
    return {k: values[k] for k in KEY_ATTRIBUTES if values.get(k) not in (None, "", [], {})}


def from_plan(plan: dict) -> list[dict[str, Any]]:
    items = []
    for rc in plan.get("resource_changes", []) or []:
        if rc.get("mode") != "managed":
            continue
        change = rc.get("change") or {}
        values = change.get("after") or change.get("before") or {}
        items.append({
            "address": rc.get("address"),
            "type": rc.get("type"),
            "name": rc.get("name"),
            "actions": change.get("actions", []),
            "region": values.get("region"),
            "tags": values.get("tags_all") or values.get("tags") or {},
            "attributes": _summary(values),
        })
    return items


def _walk_state_modules(module: dict) -> Iterable[dict]:
    yield from module.get("resources", []) or []
    for child in module.get("child_modules", []) or []:
        yield from _walk_state_modules(child)


def from_state(state: dict) -> list[dict[str, Any]]:
    root = ((state or {}).get("values") or {}).get("root_module") or {}
    items = []
    for res in _walk_state_modules(root):
        if res.get("mode") != "managed":
            continue
        values = res.get("values") or {}
        items.append({
            "address": res.get("address"),
            "type": res.get("type"),
            "name": res.get("name"),
            "actions": ["deployed"],
            "region": values.get("region"),
            "tags": values.get("tags_all") or values.get("tags") or {},
            "attributes": _summary(values),
        })
    return items
