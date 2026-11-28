"""Simulate a manual ("ClickOps") change outside Terraform, for the drift demo.

    python scripts/simulate_drift.py status
    python scripts/simulate_drift.py open      # add SSH 22 from 0.0.0.0/0 to the app security group
    python scripts/simulate_drift.py revert    # remove that rule again
    python scripts/simulate_drift.py open --dry-run

Then run drift detection (Actions -> Drift Detection -> Run workflow, or
`python -m devsecops drift --env secure --backend-config backend.hcl`): it
reports DRIFT_DETECTED, flags POL-003 in the live infrastructure and opens a
GitHub issue. After `revert`, drift detection reports IN_SYNC again.

Safe by design: the instance lives in a private subnet with no internet
gateway and no public IP, so the rule exposes nothing; only the rule tagged
with the demo description is ever removed. Requires the AWS CLI and
credentials allowed to modify the security group.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys

SG_NAME = "devsecops-capstone-dev-app-sg"
DESCRIPTION = "DRIFT-DEMO manual change outside Terraform"
RULE = {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
        "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": DESCRIPTION}]}


def aws(args: list[str], region: str, dry_run: bool = False) -> dict:
    cmd = ["aws", *args, "--region", region, "--output", "json"]
    if dry_run:
        print("DRY RUN:", " ".join(cmd))
        return {}
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(f"aws {' '.join(args[:2])} failed: {proc.stderr.strip()}")
    return json.loads(proc.stdout or "{}")


def find_group(region: str) -> dict:
    out = aws(["ec2", "describe-security-groups", "--filters", f"Name=group-name,Values={SG_NAME}"], region)
    groups = out.get("SecurityGroups", [])
    if not groups:
        raise SystemExit(f"Security group {SG_NAME} not found in {region}. Is the secure stack deployed?")
    return groups[0]


def demo_rule_present(group: dict) -> bool:
    return any(p.get("FromPort") == 22 and any(r.get("CidrIp") == "0.0.0.0/0" and r.get("Description") == DESCRIPTION
                                              for r in p.get("IpRanges", []))
               for p in group.get("IpPermissions", []))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=["status", "open", "revert"])
    parser.add_argument("--region", default=os.environ.get("AWS_REGION", "ap-south-1"))
    parser.add_argument("--dry-run", action="store_true", help="print the AWS CLI commands without running them")
    args = parser.parse_args(argv)

    if args.dry_run:
        group_id = "sg-<app-security-group>"
    else:
        if not shutil.which("aws"):
            raise SystemExit("The AWS CLI is required: https://aws.amazon.com/cli/")
        group = find_group(args.region)
        group_id = group["GroupId"]
        present = demo_rule_present(group)
        print(f"{SG_NAME} ({group_id}): demo SSH rule from 0.0.0.0/0 is {'PRESENT' if present else 'absent'}")
        if args.action == "status" or (args.action == "open" and present) or (args.action == "revert" and not present):
            return 0

    if args.action == "open":
        aws(["ec2", "authorize-security-group-ingress", "--group-id", group_id,
             "--ip-permissions", json.dumps([RULE])], args.region, args.dry_run)
        print("Opened SSH 22 from 0.0.0.0/0 outside Terraform. Now run drift detection.")
    elif args.action == "revert":
        aws(["ec2", "revoke-security-group-ingress", "--group-id", group_id,
             "--ip-permissions", json.dumps([RULE])], args.region, args.dry_run)
        print("Removed the demo rule. Drift detection should report IN_SYNC again.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
