from conftest import load

from devsecops import checkov_report
from devsecops.util import read_json
from devsecops import paths

SEVERITY = read_json(paths.SEVERITY_MAP)["checks"]


def test_secure_configuration_has_no_failed_checks():
    result = checkov_report.parse(load("checkov_secure.json"), SEVERITY)
    s = result["summary"]
    assert s["failed"] == 0
    assert s["passed"] > 50
    assert s["skipped"] == 6
    assert s["total"] == s["passed"] + s["failed"] + s["skipped"]


def test_skipped_checks_keep_their_justification():
    result = checkov_report.parse(load("checkov_secure.json"), SEVERITY)
    skipped = [f for f in result["findings"] if f["status"] == "SKIPPED"]
    assert skipped and all(f["suppress_comment"] for f in skipped)


def test_insecure_configuration_failures_are_rated_and_have_fixes():
    result = checkov_report.parse(load("checkov_insecure.json"), SEVERITY)
    failed = [f for f in result["findings"] if f["status"] == "FAILED"]
    assert result["summary"]["failed"] == len(failed) > 0
    ssh = [f for f in failed if f["check_id"] == "CKV_AWS_24"]
    assert ssh and ssh[0]["severity"] == "CRITICAL" and ssh[0]["severity_source"] == "project-map"
    assert all(f["remediation"] or f["guideline"] for f in failed)
    # failed findings are listed first, most severe first
    assert result["findings"][0]["status"] == "FAILED"
    assert result["findings"][0]["severity"] == "CRITICAL"


def test_unknown_checks_are_unrated_not_invented():
    raw = {"check_type": "terraform", "summary": {"passed": 0, "failed": 1, "skipped": 0, "parsing_errors": 0,
                                                  "resource_count": 1, "checkov_version": "x"},
           "results": {"failed_checks": [{"check_id": "CKV_CUSTOM_1", "check_name": "custom", "resource": "a.b",
                                          "severity": None, "check_result": {"result": "FAILED"}}]}}
    f = checkov_report.parse(raw, SEVERITY)["findings"][0]
    assert f["severity"] == "UNRATED" and f["severity_source"] == "none"


def test_tool_provided_severity_wins():
    raw = {"results": {"failed_checks": [{"check_id": "CKV_AWS_24", "severity": "low", "check_result": {}}]},
           "summary": {}}
    f = checkov_report.parse(raw, SEVERITY)["findings"][0]
    assert f["severity"] == "LOW" and f["severity_source"] == "checkov"


def test_empty_scan_summary_only_output():
    raw = {"passed": 0, "failed": 0, "skipped": 0, "parsing_errors": 0, "resource_count": 0, "checkov_version": "3"}
    s = checkov_report.parse(raw, SEVERITY)["summary"]
    assert s["total"] == 0 and s["checkov_version"] == "3"
