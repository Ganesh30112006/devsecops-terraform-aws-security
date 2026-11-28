import json
import subprocess

import pytest
from conftest import ROOT, load, tool_available

from devsecops import drift, paths
from devsecops.util import find_tool


def test_detects_modified_and_deleted_resources():
    drifted = drift.analyze_refresh(load("drift_refresh_plan.json"))
    by_addr = {d["address"]: d for d in drifted}

    sg = by_addr["aws_security_group.app"]
    assert sg["drift_type"] == "MODIFIED" and sg["security_relevant"] and sg["severity"] == "HIGH"
    ingress = next(a for a in sg["changed_attributes"] if a["attribute"] == "ingress")
    assert len(ingress["recorded_in_state"]) == 2 and len(ingress["actual_in_aws"]) == 3
    assert ingress["actual_in_aws"][-1]["cidr_blocks"] == ["0.0.0.0/0"]
    assert "incident" in sg["recommended_action"]

    pab = by_addr["aws_s3_bucket_public_access_block.data"]
    assert pab["drift_type"] == "DELETED" and "CloudTrail" in pab["recommended_action"]


def test_pending_changes_are_linked_to_drift():
    drifted = {d["address"] for d in drift.analyze_refresh(load("drift_refresh_plan.json"))}
    pending = drift.analyze_config_plan(load("drift_config_plan.json"), drifted)
    actions = {p["address"]: (p["action"], p["caused_by_drift"]) for p in pending}
    assert actions == {
        "aws_security_group.app": ("update", True),
        "aws_s3_bucket_public_access_block.data": ("create", True),
    }


def test_no_drift_is_in_sync():
    rep = drift.build_report("secure", "x", {"resource_drift": [], "prior_state": {}}, {"resource_changes": []}, None, [])
    assert rep["status"] == "IN_SYNC"


def test_errors_are_reported_not_hidden():
    rep = drift.build_report("secure", "x", None, None, None, ["terraform init failed"])
    assert rep["status"] == "ERROR"


def test_actual_state_input_uses_refreshed_resources():
    data = drift.actual_state_policy_input(load("drift_refresh_plan.json"))
    addresses = {rc["address"] for rc in data["resource_changes"]}
    assert "aws_security_group.app" in addresses
    assert "aws_s3_bucket_public_access_block.data" not in addresses  # deleted in AWS


@pytest.mark.skipif(not tool_available("conftest"), reason="conftest is not installed")
def test_live_state_is_re_evaluated_against_policies(tmp_path):
    policy_input = tmp_path / "actual.json"
    refresh = load("drift_refresh_plan.json")
    policy_input.write_text(json.dumps(drift.actual_state_policy_input(refresh)), encoding="utf-8")
    proc = subprocess.run([find_tool("conftest"), "test", str(policy_input), "-p", str(paths.POLICY_DIR),
                           "--data", str(paths.POLICY_DATA_DIR), "--all-namespaces", "-o", "json"],
                          capture_output=True, text=True, cwd=ROOT)
    rep = drift.build_report("secure", "x", refresh, load("drift_config_plan.json"), json.loads(proc.stdout), [])
    assert rep["status"] == "DRIFT_DETECTED"
    failed = {p["policy_id"] for p in rep["actual_state_policy_evaluation"]["policies"] if p["status"] == "FAIL"}
    assert failed == {"POL-001", "POL-003"}
    md = drift.markdown(rep)
    assert "DRIFT_DETECTED" in md and "POL-003" in md
