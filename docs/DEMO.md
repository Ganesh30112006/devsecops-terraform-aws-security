# Demonstration script

Each scenario maps to a module of the project. Scenarios 1–4 need no AWS account.

## 1. Secure infrastructure passes (Modules 1–3)

```bash
python -m devsecops scan --env secure --offline
```

Expected: every Terraform step succeeds, Checkov reports 0 failed checks (the skipped ones each have a written reason), all 7 OPA policies pass, and the security gate is **APPROVED**.

## 2. Insecure infrastructure is blocked (Modules 2–3)

```bash
python -m devsecops scan --env insecure --offline --no-fail
python -m devsecops expect-rejected --report reports/latest/insecure/security_report.json
```

Expected: gate **REJECTED**. Checkov finds the public bucket, missing encryption, SSH/RDP from `0.0.0.0/0`, admin IAM and more. Each OPA policy POL-001 … POL-007 lists the offending resources, the reason, and a fix.

## 3. A developer weakens the secure stack (Module 4)

```bash
python -m devsecops scan --env secure --offline --var-file examples/insecure-change.tfvars --no-fail
```

Expected: **REJECTED**. Checkov CKV_AWS_24 fails, along with OPA POL-003 (SSH from the internet), POL-004 (region `eu-west-3`) and POL-006 (`c5.4xlarge`).

To show the same thing on GitHub, open a pull request that changes `admin_cidr` in `terraform/environments/secure/variables.tf` to `"0.0.0.0/0"`. The **Security validation** check fails, the bot comment explains why, and branch protection blocks the merge.

## 4. Policy tests and configurable policy (Module 3)

```bash
conftest verify -p policies/opa --data policies/opa/data
```

Then add `"eu-west-3"` to `approved_regions` in `policies/opa/data/policy_config.json` and rerun scenario 3. POL-004 no longer fails, without any Rego change. Revert the edit afterwards.

## 5. Approved deployment (Module 4, needs AWS)

Merge a secure change to `main`. The pipeline approves, the **Deploy to AWS** job waits, a reviewer approves the `production` environment, and Terraform applies the scanned plan.

## 6. Drift detection (Module 5, needs a deployed stack)

1. In the AWS console, add an inbound rule `SSH 22 from 0.0.0.0/0` to the security group `devsecops-capstone-dev-app-sg`.
2. Run **Actions → Drift Detection → Run workflow**, or `python -m devsecops drift --env secure --backend-config backend.hcl` locally.

Expected: status **DRIFT_DETECTED**. `aws_security_group.app` is shown as MODIFIED with severity HIGH and the changed `ingress` attribute (state vs AWS), plus a recommended action. The live-infrastructure policy check reports POL-003, and a GitHub issue labelled `drift` is opened. Nothing is changed automatically. Remove the rule (or re-run the approved deployment) and run drift detection again: the status returns to **IN_SYNC** and the issue closes.

## 7. Dashboard (Module 6)

```bash
python scripts/fetch_ci_reports.py     # optional: pipeline history from GitHub
streamlit run dashboard/app.py
```

Switch between the `secure` and `insecure` environments and walk through the Overview, Checkov, OPA, Infrastructure, Deployments, Drift and History tabs.
