"""Renders the Streamlit dashboard headlessly against real generated reports."""

import shutil
from pathlib import Path

import pytest
from conftest import FIXTURES, ROOT, load

from devsecops import deployments, drift, report

st_testing = pytest.importorskip("streamlit.testing.v1")
APP = str(ROOT / "dashboard" / "app.py")
STEPS = {"fmt": "success", "init": "success", "validate": "success", "plan": "success", "show": "success"}


def _populate():
    for env in ("secure", "insecure"):
        rep = report.build(env, f"terraform/environments/{env}", STEPS, load(f"plan_{env}.json"),
                           load(f"checkov_{env}.json"), load(f"conftest_{env}.json"))
        saved = report.save(rep)
    deployments.save(deployments.record("secure", "SUCCEEDED", security_report=report.save(
        report.build("secure", "x", STEPS, load("plan_secure.json"), load("checkov_secure.json"),
                     load("conftest_secure.json")))["latest"]))
    drift.save(drift.build_report("secure", "x", load("drift_refresh_plan.json"),
                                  load("drift_config_plan.json"), None, []))
    return saved


def test_dashboard_renders_with_reports(reports_dir):
    _populate()
    at = st_testing.AppTest.from_file(APP, default_timeout=60).run()
    assert not at.exception, at.exception
    text = " ".join(m.value for m in at.markdown)
    assert "Security gate" in text and "APPROVED" in text
    assert any(m.label == "Total checks" for m in at.metric)


def test_dashboard_shows_rejected_environment(reports_dir):
    _populate()
    at = st_testing.AppTest.from_file(APP, default_timeout=60).run()
    at.segmented_control[0].set_value("insecure").run()
    assert not at.exception, at.exception
    assert any("REJECTED" in m.value for m in at.markdown)
    assert any("Why the deployment is blocked" in e.value for e in at.error)


def test_dashboard_empty_state_has_no_fake_numbers(reports_dir):
    at = st_testing.AppTest.from_file(APP, default_timeout=60).run()
    assert not at.exception
    assert any("No reports found" in i.value for i in at.info)
    assert len(at.metric) == 0
