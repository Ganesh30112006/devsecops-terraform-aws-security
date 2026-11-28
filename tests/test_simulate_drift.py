import importlib.util

from conftest import ROOT

spec = importlib.util.spec_from_file_location("simulate_drift", ROOT / "scripts" / "simulate_drift.py")
sim = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sim)


def test_dry_run_does_not_call_aws(capsys):
    assert sim.main(["open", "--dry-run"]) == 0
    assert "authorize-security-group-ingress" in capsys.readouterr().out
    assert sim.main(["revert", "--dry-run"]) == 0
    assert "revoke-security-group-ingress" in capsys.readouterr().out


def test_only_the_tagged_demo_rule_counts():
    demo = {"IpPermissions": [{"FromPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": sim.DESCRIPTION}]}]}
    other = {"IpPermissions": [{"FromPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "someone else"}]}]}
    internal = {"IpPermissions": [{"FromPort": 22, "IpRanges": [{"CidrIp": "10.20.0.0/24"}]}]}
    assert sim.demo_rule_present(demo)
    assert not sim.demo_rule_present(other)
    assert not sim.demo_rule_present(internal)
