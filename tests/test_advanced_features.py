"""Exceptions (waivers), security score, compliance mapping, secrets gate,
plan fingerprint verification and post-deploy verification."""

import json
from datetime import date

import pytest
from conftest import FIXTURES, load, tool_available

from devsecops import cli, compliance, deployments, drift, exceptions, paths, report
from devsecops.util import read_json

STEPS = {"fmt": "success", "init": "success", "validate": "success", "plan": "success", "show": "success"}
TODAY = date(2026, 11, 28)


def build(env, **kw):
    return report.build(env, f"terraform/environments/{env}", STEPS, load(f"plan_{env}.json"),
                        load(f"checkov_{env}.json"), load(f"conftest_{env}.json"), today=TODAY, **kw)


def waiver(**overrides):
    base = {"id": "EXC-1", "policy_id": "POL-006", "resource": "aws_instance.*",
            "justification": "GPU benchmark for 2 weeks", "approved_by": "guide@college", "expires": "2026-12-15"}
    return {**base, **overrides}


# --- exceptions ---------------------------------------------------------------------------
def test_exception_validation_states():
    out = exceptions.validate([
        waiver(),
        waiver(id="EXC-2", expires="2026-11-01"),                    # expired
        waiver(id="EXC-3", expires="2027-06-01"),                    # too far ahead
        waiver(id="EXC-4", check_id="CKV_AWS_24"),                   # both ids
        {"id": "EXC-5", "policy_id": "POL-001", "resource": "x"},    # missing fields
    ], TODAY)
    assert [e["status"] for e in out] == ["ACTIVE", "EXPIRED", "INVALID", "INVALID", "INVALID"]


def test_active_exception_waives_only_matching_violation(monkeypatch, tmp_path):
    cfg = tmp_path / "exceptions.json"
    cfg.write_text(json.dumps({"max_days": 90, "exceptions": [waiver()]}), encoding="utf-8")
    monkeypatch.setattr(paths, "EXCEPTIONS", cfg)
    rep = build("insecure")
    pol6 = next(p for p in rep["opa"]["policies"] if p["policy_id"] == "POL-006")
    assert pol6["status"] == "PASS" and pol6["resources_waived"] == 1
    assert any(r["status"] == "WAIVED" and r["waiver"] == "EXC-1" for r in rep["opa"]["results"])
    assert rep["gate"]["decision"] == "REJECTED"             # the other policies still block
    assert not any("POL-006" in r for r in rep["gate"]["reasons"])


def test_expired_exception_does_not_waive(monkeypatch, tmp_path):
    cfg = tmp_path / "exceptions.json"
    cfg.write_text(json.dumps({"exceptions": [waiver(expires="2026-01-01")]}), encoding="utf-8")
    monkeypatch.setattr(paths, "EXCEPTIONS", cfg)
    rep = build("insecure")
    assert any("POL-006" in r for r in rep["gate"]["reasons"])
    assert rep["exceptions"][0]["status"] == "EXPIRED"


def test_checkov_finding_can_be_waived():
    ck = {"findings": [{"check_id": "CKV_AWS_24", "resource": "aws_security_group.a", "status": "FAILED",
                        "severity": "CRITICAL"}],
          "summary": {"failed": 1, "failed_by_severity": {"CRITICAL": 1}}}
    exc = exceptions.validate([waiver(policy_id=None, check_id="CKV_AWS_24", resource="aws_security_group.*")], TODAY)
    exceptions.apply(ck, None, exc)
    assert ck["findings"][0]["status"] == "WAIVED" and ck["summary"]["failed"] == 0 and exc[0]["matched"] == 1


# --- score and compliance --------------------------------------------------------------
def test_secure_scores_a_and_insecure_scores_f():
    secure, insecure = build("secure"), build("insecure")
    assert secure["score"]["grade"] == "A" and secure["score"]["value"] == 100.0
    assert insecure["score"]["grade"] in ("D", "F") and insecure["score"]["critical_open"] > 0


def test_critical_failure_caps_grade():
    rep = {"checkov": {"findings": [{"severity": "LOW", "status": "PASSED"}] * 200 +
                                   [{"severity": "CRITICAL", "status": "FAILED"}]}}
    s = compliance.score(rep)
    assert s["value"] > 90 and s["grade"] == "D"


def test_compliance_mapping():
    secure = {f["framework"]: f for f in build("secure")["compliance"]["frameworks"]}
    insecure = {f["framework"]: f for f in build("insecure")["compliance"]["frameworks"]}
    assert set(secure) == {"CIS-AWS", "NIST-800-53", "ISO-27001"}
    assert all(f["failed"] == 0 and f["passed"] > 0 for f in secure.values())
    cis = {c["control"]: c for c in insecure["CIS-AWS"]["controls"]}
    assert cis["5.2"]["status"] == "FAIL" and "POL-003" in cis["5.2"]["failing_checks"]
    assert cis["1.16"]["status"] == "FAIL"


# --- secrets ---------------------------------------------------------------------------
def test_secret_in_repository_blocks_deployment():
    leak = {"check_type": "secrets", "summary": {"passed": 0, "failed": 1, "skipped": 0, "parsing_errors": 0,
                                                  "resource_count": 1, "checkov_version": "3"},
            "results": {"failed_checks": [{"check_id": "CKV_SECRET_2", "check_name": "AWS Access Key",
                                           "resource": "abc", "repo_file_path": "/terraform/x.tf",
                                           "file_line_range": [3, 3], "check_result": {"result": "FAILED"}}]}}
    rep = build("secure", secrets_raw=leak)
    assert rep["gate"]["decision"] == "REJECTED"
    assert any("Secrets scan" in r for r in rep["gate"]["reasons"])
    assert rep["score"]["critical_open"] == 1


def test_clean_secrets_scan_keeps_approval():
    clean = {"passed": 0, "failed": 0, "skipped": 0, "parsing_errors": 0, "resource_count": 0, "checkov_version": "3"}
    assert build("secure", secrets_raw=clean)["gate"]["decision"] == "APPROVED"


# --- plan fingerprint ----------------------------------------------------------------------
def test_verify_plan_accepts_only_the_approved_bytes(reports_dir, tmp_path):
    plan = tmp_path / "tfplan.binary"
    plan.write_bytes(b"approved plan bytes")
    from devsecops.scanner import sha256_file
    saved = report.save(build("secure", plan_sha256=sha256_file(plan)))["latest"]
    assert cli.main(["verify-plan", "--report", str(saved), "--plan", str(plan)]) == 0
    plan.write_bytes(b"tampered plan bytes")
    assert cli.main(["verify-plan", "--report", str(saved), "--plan", str(plan)]) == 1


def test_verify_plan_refuses_rejected_report(reports_dir, tmp_path):
    plan = tmp_path / "tfplan.binary"
    plan.write_bytes(b"x")
    from devsecops.scanner import sha256_file
    saved = report.save(build("insecure", plan_sha256=sha256_file(plan)))["latest"]
    assert cli.main(["verify-plan", "--report", str(saved), "--plan", str(plan)]) == 1


# --- post-deploy verification ----------------------------------------------------------
@pytest.mark.skipif(not tool_available("conftest"), reason="conftest is not installed")
def test_post_deploy_verification_flags_live_violation(reports_dir, tmp_path):
    refresh = load("drift_refresh_plan.json")       # live state with SSH opened to 0.0.0.0/0
    state = tmp_path / "state.json"
    state.write_text(json.dumps(refresh["prior_state"]), encoding="utf-8")
    plan = tmp_path / "plan.json"
    plan.write_text(json.dumps({"configuration": refresh["configuration"], "variables": refresh["variables"]}),
                    encoding="utf-8")
    rec = deployments.record("secure", "SUCCEEDED", state_json=state, plan_json=plan)
    ver = rec["post_deploy_verification"]
    assert ver["status"] == "FAIL"
    assert ver["policies"]["POL-003"] == "FAIL" and ver["policies"]["POL-002"] == "PASS"
    # Regression (found in the live deployment): the provider region comes from
    # var.aws_region, so it must resolve from the applied plan's variables.
    assert ver["policies"]["POL-004"] == "PASS"
    assert {v["policy_id"] for v in ver["violations"]} == {"POL-001", "POL-003"}


def test_state_policy_input_shape():
    refresh = load("drift_refresh_plan.json")
    data = drift.state_policy_input(refresh["prior_state"])
    assert data["resource_changes"] and all(rc["change"]["actions"] == ["no-op"] for rc in data["resource_changes"])


def test_doctor_runs():
    assert cli.main(["doctor"]) in (0, 1)


def test_exceptions_config_ships_empty():
    assert read_json(paths.EXCEPTIONS)["exceptions"] == []
