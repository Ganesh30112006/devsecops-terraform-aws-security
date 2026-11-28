"""Command line interface: python -m devsecops <command> ...

Commands
  doctor             check that Terraform, Conftest, Checkov (and optionally git/gh/AWS) are ready
  demo               run all demonstration scenarios offline and print a comparison
  scan               run fmt/init/validate/plan, Checkov, secrets scan and Conftest locally; apply the gate
  verify-plan        refuse a plan file whose SHA-256 differs from the approved one
  report             build the unified report from artifacts produced by CI steps
  gate               print the gate decision of a report; exit 1 when REJECTED
  expect-rejected    assert that a report was rejected by every mandatory policy (insecure fixture test)
  drift              detect drift between Terraform code, state and AWS (never applies)
  record-deployment  store a deployment record (SUCCEEDED / FAILED / BLOCKED)
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from devsecops import deployments, drift, paths, report as report_mod
from devsecops.util import read_json


def _target(args) -> Path:
    if args.dir:
        return Path(args.dir)
    return paths.ENVIRONMENTS_DIR / args.env


def _github_output(**values: str) -> None:
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf-8") as fh:
            for k, v in values.items():
                fh.write(f"{k}={v}\n")


def _github_summary(markdown_path: Path) -> None:
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary and markdown_path.exists():
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(markdown_path.read_text(encoding="utf-8"))


def _print_gate(rep: dict) -> None:
    g, s = rep["gate"], rep["summary"]
    print("")
    print(f"Security gate: {g['decision']}  (environment: {rep['environment']}, plan mode: {rep['terraform']['plan_mode']})")
    print(f"Checks: total {s['total_checks']}, passed {s['passed_checks']}, failed {s['failed_checks']}, "
          f"skipped {s['skipped_checks']}")
    for r in g["reasons"]:
        print(f"  - {r}")


def cmd_scan(args) -> int:
    from devsecops import scanner  # imported lazily: needs terraform/conftest only for this command

    env = args.env if not args.dir else (args.name or Path(args.dir).name)
    rep = scanner.scan(_target(args), env, offline=args.offline, backend_config=args.backend_config,
                       var_files=args.var_file)
    saved = report_mod.save(rep)
    _print_gate(rep)
    print(f"\nReport: {saved['latest']}\nHistory: {saved['history']}")
    return 0 if rep["gate"]["decision"] == "APPROVED" or args.no_fail else 1


def cmd_report(args) -> int:
    steps = dict(s.split("=", 1) for s in args.step)
    def load(p):
        return read_json(p) if p and Path(p).exists() and Path(p).stat().st_size > 0 else None
    from devsecops.scanner import sha256_file
    rep = report_mod.build(args.env, args.target_dir, steps, load(args.plan_json), load(args.checkov_json),
                           load(args.conftest_json), load(args.secrets_json),
                           plan_sha256=sha256_file(Path(args.plan_file)) if args.plan_file else None)
    saved = report_mod.save(rep)
    _print_gate(rep)
    _github_summary(saved["markdown"])
    _github_output(decision=rep["gate"]["decision"], report=str(saved["latest"]),
                   history=str(saved["history"]), markdown=str(saved["markdown"]))
    print(f"\nReport: {saved['latest']}")
    return 0


def cmd_gate(args) -> int:
    rep = read_json(args.report)
    _print_gate(rep)
    return 0 if rep["gate"]["decision"] == "APPROVED" else 1


def cmd_verify_plan(args) -> int:
    """Refuse to deploy unless this exact plan file was APPROVED by the gate."""
    from devsecops.scanner import sha256_file
    rep = read_json(args.report)
    expected = rep.get("terraform", {}).get("plan_sha256")
    actual = sha256_file(Path(args.plan))
    problems = []
    if rep.get("gate", {}).get("decision") != "APPROVED":
        problems.append(f"the security report decision is {rep.get('gate', {}).get('decision')}, not APPROVED")
    if not expected:
        problems.append("the security report has no plan fingerprint")
    elif actual != expected:
        problems.append(f"plan SHA-256 {actual} does not match the approved plan {expected}")
    if problems:
        print("Plan verification FAILED - refusing to deploy:")
        for p in problems:
            print(f"  - {p}")
        return 1
    print(f"Plan verified: SHA-256 {actual} matches the plan approved in scan {rep['run_id']}.")
    return 0


def cmd_doctor(args) -> int:
    from devsecops import doctor
    return doctor.run()


def cmd_demo(args) -> int:
    from devsecops import doctor
    return doctor.demo()


def cmd_expect_rejected(args) -> int:
    rep = read_json(args.report)
    problems = []
    if rep["gate"]["decision"] != "REJECTED":
        problems.append("the insecure configuration was APPROVED by the gate")
    if not rep.get("checkov") or rep["checkov"]["summary"]["failed"] == 0:
        problems.append("Checkov reported no failed checks")
    policies = {p["policy_id"]: p["status"] for p in (rep.get("opa") or {}).get("policies", [])}
    expected = [pid for pid, p in read_json(paths.POLICY_CONFIG)["policy_config"]["policies"].items()
                if p.get("mandatory")]
    for pid in expected:
        if policies.get(pid) != "FAIL":
            problems.append(f"policy {pid} did not reject the insecure configuration (status: {policies.get(pid)})")
    if problems:
        print("Insecure-fixture regression test FAILED:")
        for p in problems:
            print(f"  - {p}")
        return 1
    msg = (f"Insecure-fixture regression test passed: gate REJECTED, all {len(expected)} mandatory policies failed, "
           f"Checkov failed {rep['checkov']['summary']['failed']} checks.")
    print(msg)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        score = rep.get("score") or {}
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(f"## 🧪 Self-test passed: deliberately insecure stack was REJECTED (as expected)\n\n"
                     f"`terraform/environments/insecure` is a test fixture that breaks every mandatory rule; "
                     f"its score of {score.get('value')} ({score.get('grade')}) is the expected result. "
                     f"{msg}\n\nThe deployable stack's result is in the **Security validation** summary.\n\n")
    return 0


def cmd_drift(args) -> int:
    env = args.env if not args.dir else (args.name or Path(args.dir).name)
    rep = drift.detect(_target(args), env, backend_config=args.backend_config, init=not args.no_init)
    saved = drift.save(rep)
    _github_summary(saved["markdown"])
    _github_output(drift_status=rep["status"], drift_report=str(saved["latest"]), drift_markdown=str(saved["markdown"]))
    print(saved["markdown"].read_text(encoding="utf-8"))
    print(f"Report: {saved['latest']}")
    if rep["status"] == "ERROR":
        return 1
    if args.fail_on_drift and rep["status"] == "DRIFT_DETECTED":
        return 2
    return 0


def cmd_record(args) -> int:
    rec = deployments.record(args.env, args.status, Path(args.report) if args.report else None,
                             Path(args.state_json) if args.state_json else None,
                             Path(args.outputs_json) if args.outputs_json else None, args.note,
                             Path(args.plan_json) if args.plan_json else None)
    saved = deployments.save(rec)
    print(f"Deployment {rec['status']} recorded: {saved['history']}")
    ver = rec.get("post_deploy_verification")
    if ver:
        print(f"Post-deploy verification of the live infrastructure: {ver['status']} "
              f"({ver['resources_checked']} resources checked)")
        for v in ver["violations"]:
            print(f"  - {v['message']}")
        if args.fail_on_verification and ver["status"] == "FAIL":
            return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m devsecops", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)

    def target_args(sp):
        sp.add_argument("--env", default="secure", help="environment under terraform/environments (default: secure)")
        sp.add_argument("--dir", help="scan an arbitrary Terraform directory instead of --env")
        sp.add_argument("--name", help="environment label to use with --dir")
        sp.add_argument("--backend-config", help="backend config file passed to terraform init")

    sp = sub.add_parser("scan", help="full local security validation")
    target_args(sp)
    sp.add_argument("--offline", action="store_true", help="plan without AWS credentials (scan only)")
    sp.add_argument("--var-file", action="append", default=[], help="tfvars file passed to terraform plan (repeatable)")
    sp.add_argument("--no-fail", action="store_true", help="exit 0 even when the gate rejects")
    sp.set_defaults(func=cmd_scan)

    sp = sub.add_parser("report", help="build a report from CI artifacts")
    sp.add_argument("--env", required=True)
    sp.add_argument("--target-dir", required=True)
    sp.add_argument("--plan-json")
    sp.add_argument("--checkov-json")
    sp.add_argument("--conftest-json")
    sp.add_argument("--secrets-json", help="Checkov secrets-framework JSON")
    sp.add_argument("--plan-file", help="binary plan file, fingerprinted with SHA-256")
    sp.add_argument("--step", action="append", default=[], help="terraform step outcome, e.g. fmt=success")
    sp.set_defaults(func=cmd_report)

    sp = sub.add_parser("gate", help="evaluate a saved report")
    sp.add_argument("--report", required=True)
    sp.set_defaults(func=cmd_gate)

    sp = sub.add_parser("verify-plan", help="check a plan file is the one the gate approved (SHA-256)")
    sp.add_argument("--report", required=True)
    sp.add_argument("--plan", required=True)
    sp.set_defaults(func=cmd_verify_plan)

    sp = sub.add_parser("doctor", help="check that every required tool is installed")
    sp.set_defaults(func=cmd_doctor)

    sp = sub.add_parser("demo", help="run every demonstration scenario offline and compare the results")
    sp.set_defaults(func=cmd_demo)

    sp = sub.add_parser("expect-rejected", help="assert an insecure fixture is rejected")
    sp.add_argument("--report", required=True)
    sp.set_defaults(func=cmd_expect_rejected)

    sp = sub.add_parser("drift", help="detect infrastructure drift (read-only)")
    target_args(sp)
    sp.add_argument("--no-init", action="store_true", help="skip terraform init (already initialised)")
    sp.add_argument("--fail-on-drift", action="store_true", help="exit 2 when drift is detected")
    sp.set_defaults(func=cmd_drift)

    sp = sub.add_parser("record-deployment", help="store a deployment record")
    sp.add_argument("--env", required=True)
    sp.add_argument("--status", required=True, choices=sorted(deployments.STATUSES))
    sp.add_argument("--report", help="security report that approved/blocked this deployment")
    sp.add_argument("--state-json", help="output of terraform show -json after apply")
    sp.add_argument("--outputs-json", help="output of terraform output -json")
    sp.add_argument("--plan-json", help="terraform show -json of the applied plan (configuration for verification)")
    sp.add_argument("--note")
    sp.add_argument("--fail-on-verification", action="store_true",
                    help="exit 1 if the deployed resources violate a policy")
    sp.set_defaults(func=cmd_record)
    return p


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    args = build_parser().parse_args(argv)
    return args.func(args)
