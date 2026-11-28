from conftest import load

from devsecops import opa_report, paths
from devsecops.util import read_json

CONFIG = read_json(paths.POLICY_CONFIG)


def test_secure_plan_passes_every_policy_with_explanations():
    result = opa_report.parse(load("conftest_secure.json"), load("plan_secure.json"), CONFIG)
    assert result["summary"]["policies_passed"] == 8
    assert result["summary"]["failed"] == 0
    for p in result["policies"]:
        assert p["status"] == "PASS" and p["resources_evaluated"] > 0
    passes = [r for r in result["results"] if r["status"] == "PASS"]
    assert all(r["message"].startswith(f"[{r['policy_id']}]") for r in passes)


def test_insecure_plan_fails_every_mandatory_policy():
    result = opa_report.parse(load("conftest_insecure.json"), load("plan_insecure.json"), CONFIG)
    statuses = {p["policy_id"]: p["status"] for p in result["policies"]}
    assert statuses == {**{f"POL-00{i}": "FAIL" for i in range(1, 8)}, "POL-008": "PASS"}
    failures = [r for r in result["results"] if r["status"] == "FAIL"]
    assert all(r["remediation"] and r["severity"] for r in failures)


def test_specific_violations_are_attributed_to_the_right_resources():
    result = opa_report.parse(load("conftest_insecure.json"), load("plan_insecure.json"), CONFIG)
    failed = {(r["policy_id"], r["resource"]) for r in result["results"] if r["status"] == "FAIL"}
    assert ("POL-001", "aws_s3_bucket_acl.public_assets") in failed
    assert ("POL-002", "aws_ebs_volume.scratch") in failed
    assert ("POL-003", "aws_security_group.open_admin") in failed
    assert ("POL-004", "provider.aws") in failed
    assert ("POL-006", "aws_instance.web") in failed
    assert ("POL-007", "aws_iam_role_policy_attachment.ci_admin") in failed
    # the subnet has no instance type, so POL-006 is not evaluated for it
    assert ("POL-006", "aws_subnet.public") not in failed


def test_applicability_selectors():
    plan = load("plan_secure.json")
    taggable = opa_report.applicable_addresses({"resource_types": ["*taggable*"]}, plan)
    assert "aws_vpc.main" in taggable and "aws_iam_role_policy.app_read_data" not in taggable
    assert opa_report.applicable_addresses({"resource_types": ["provider:aws"]}, plan) == ["provider.aws"]


def test_deleted_resources_are_not_evaluated():
    plan = {"resource_changes": [{"address": "aws_s3_bucket.old", "mode": "managed", "type": "aws_s3_bucket",
                                  "change": {"actions": ["delete"], "after": None}}]}
    assert opa_report.plan_resources(plan) == []
