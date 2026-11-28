"""Runs the real Rego policies through Conftest against real Terraform plans."""

import json
import subprocess

import pytest
from conftest import FIXTURES, ROOT, tool_available

from devsecops import paths
from devsecops.util import find_tool

pytestmark = pytest.mark.skipif(not tool_available("conftest"), reason="conftest is not installed")


def conftest_test(plan: str):
    proc = subprocess.run([find_tool("conftest"), "test", str(FIXTURES / plan), "-p", str(paths.POLICY_DIR),
                           "--data", str(paths.POLICY_DATA_DIR), "--all-namespaces", "-o", "json"],
                          capture_output=True, text=True, cwd=ROOT)
    return proc.returncode, json.loads(proc.stdout)


def test_rego_unit_tests_pass():
    proc = subprocess.run([find_tool("conftest"), "verify", "-p", str(paths.POLICY_DIR),
                           "--data", str(paths.POLICY_DATA_DIR), "--no-color"],
                          capture_output=True, text=True, cwd=ROOT)
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_secure_plan_has_no_violations():
    code, out = conftest_test("plan_secure.json")
    assert code == 0
    assert sum(len(e.get("failures") or []) for e in out) == 0


def test_insecure_plan_violates_all_mandatory_policies():
    code, out = conftest_test("plan_insecure.json")
    assert code == 1
    ids = {f["metadata"]["policy_id"] for e in out for f in e.get("failures") or []}
    assert ids == {f"POL-00{i}" for i in range(1, 8)}
