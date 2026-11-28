from conftest import load

from devsecops import cli, deployments, gate, report
from devsecops.util import read_json

OK_STEPS = {"fmt": "success", "init": "success", "validate": "success", "plan": "success", "show": "success"}


def build(env, steps=OK_STEPS, checkov=True, conftest=True):
    return report.build(env, f"terraform/environments/{env}", steps, load(f"plan_{env}.json"),
                        load(f"checkov_{env}.json") if checkov else None,
                        load(f"conftest_{env}.json") if conftest else None)


def test_secure_report_is_approved():
    rep = build("secure")
    assert rep["gate"] == {"decision": "APPROVED", "reasons": []}
    assert rep["summary"]["status"] == "PASS"
    assert rep["summary"]["failed_checks"] == 0
    assert rep["terraform"]["plan_mode"] == "offline"
    assert rep["inventory"] and rep["settings"]["approved_regions"]


def test_insecure_report_is_rejected_with_reasons():
    rep = build("insecure")
    assert rep["gate"]["decision"] == "REJECTED"
    joined = " ".join(rep["gate"]["reasons"])
    assert "Checkov" in joined and "POL-003" in joined and "POL-007" in joined


def test_formatting_failure_blocks_deployment():
    rep = build("secure", steps={**OK_STEPS, "fmt": "failure"})
    assert rep["gate"]["decision"] == "REJECTED"
    assert any("fmt" in r for r in rep["gate"]["reasons"])


def test_missing_scanner_results_fail_closed():
    rep = build("secure", checkov=False, conftest=False)
    assert rep["gate"]["decision"] == "REJECTED"
    assert len(rep["gate"]["reasons"]) == 2


def test_severity_threshold_is_configurable():
    rep = build("insecure")
    relaxed = {"checkov": {"blocking_severities": []}, "opa": {"block_on_enforcement": []}}
    assert gate.evaluate(rep, relaxed)["decision"] == "APPROVED"


def test_save_writes_latest_history_and_markdown(reports_dir):
    saved = report.save(build("secure"))
    assert saved["latest"].exists() and saved["history"].exists()
    md = saved["markdown"].read_text(encoding="utf-8")
    assert "APPROVED" in md and "POL-001" in md


def test_cli_report_gate_and_expect_rejected(reports_dir, tmp_path):
    from conftest import FIXTURES
    args = ["report", "--env", "insecure", "--target-dir", "terraform/environments/insecure",
            "--plan-json", str(FIXTURES / "plan_insecure.json"),
            "--checkov-json", str(FIXTURES / "checkov_insecure.json"),
            "--conftest-json", str(FIXTURES / "conftest_insecure.json")]
    args += [f"--step={k}={v}" for k, v in OK_STEPS.items()]
    assert cli.main(args) == 0
    latest = reports_dir / "latest" / "insecure" / "security_report.json"
    assert cli.main(["gate", "--report", str(latest)]) == 1
    assert cli.main(["expect-rejected", "--report", str(latest)]) == 0

    secure = report.save(build("secure"))["latest"]
    assert cli.main(["gate", "--report", str(secure)]) == 0
    assert cli.main(["expect-rejected", "--report", str(secure)]) == 1


def test_deployment_record(reports_dir):
    scan = report.save(build("secure"))["latest"]
    rec = deployments.record("secure", "blocked", security_report=scan, note="test")
    saved = deployments.save(rec)
    stored = read_json(saved["history"])
    assert stored["status"] == "BLOCKED" and stored["security_scan"]["gate_decision"] == "APPROVED"
