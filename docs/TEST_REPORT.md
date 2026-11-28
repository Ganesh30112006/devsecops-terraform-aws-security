# Test report

Testing date: 28 November 2026. Tool versions: Terraform 1.17.2, AWS provider 6.x, Checkov 3.4.11, Conftest 0.71.1 (OPA 1.21.1), Python 3.11 locally and 3.12 in CI.

Every result below was produced by running the project. Nothing here is estimated.

## 1. Automated test suites

| Suite | Command | Result |
|---|---|---|
| Terraform formatting | `terraform fmt -check -recursive terraform/` | Clean |
| Terraform validation | `terraform validate` in `secure`, `insecure`, `bootstrap` | All 3 valid |
| Rego policy unit tests (positive and negative cases for all 8 policies) | `conftest verify -p policies/opa --data policies/opa/data` | **54 / 54 passed** |
| Python unit and integration tests (parsers, gate, drift, exceptions, compliance, score, plan verification, post-deploy verification, dashboard rendering, real Conftest runs) | `python -m pytest` | **48 / 48 passed** |
| Insecure-fixture regression (runs in CI on every push) | `python -m devsecops expect-rejected ...` | Passed: all 7 mandatory policies reject it |

## 2. Security scenarios (`python -m devsecops demo`)

| Scenario | Expected | Gate | Score | Failed checks | Failed policies |
|---|---|---|---|---|---|
| Secure stack | APPROVED | **APPROVED** | 100.0 (A) | 0 | none |
| Deliberately insecure stack | REJECTED | **REJECTED** | 32.3 (F) | 96 | POL-001 … POL-007 (all mandatory) |
| Secure stack + insecure change (`examples/insecure-change.tfvars`) | REJECTED | **REJECTED** | 80.2 (D, capped by a CRITICAL finding) | 30 | POL-003, POL-004, POL-006 |

Secure-stack detail: Checkov 86 passed, 0 failed, 6 skipped (each with an inline justification). OPA: 8 of 8 policies pass with 62 resource evaluations. Secrets scan: 0 findings. CIS AWS, NIST 800-53 and ISO 27001 mapped controls: 100% passed.

## 3. Live tests against AWS (account in ap-south-1) and GitHub

| # | Test | What was checked | Result |
|---|---|---|---|
| L1 | Keyless CI login | GitHub OIDC → `devsecops-capstone-github-plan` role. The first attempt failed because GitHub issues *immutable* subjects; after updating the trust policy it succeeded | **Pass** (after fix) |
| L2 | Real plan on push to `main` | Plan mode `aws`, 31 resources to create, real AMI and account ID | **Pass** |
| L3 | Gate on real plan | 148 / 148 checks passed, score 100 (A), 0 secrets, all compliance frameworks 100% → **APPROVED** | **Pass** |
| L4 | Plan provenance | Plan SHA-256 recorded in the report; signed build-provenance attestation stored by GitHub (1 attestation for the plan digest) | **Pass** |
| L5 | Approval gate | Deploy job stops in `waiting` until a reviewer approves `production`. An attempt to approve it automatically was refused, as it should be | **Pass** |
| L6 | Insecure pull request ([PR #1](https://github.com/Ganesh30112006/devsecops-terraform-aws-security/pull/1), re-opened as [PR #6](https://github.com/Ganesh30112006/devsecops-terraform-aws-security/pull/6)) | `admin_cidr = 0.0.0.0/0`: real-AWS plan → **REJECTED** (Checkov CKV_AWS_24 + OPA POL-003), bot comment explains the fix, deploy skipped | **Pass** |
| L7 | Branch protection | `main` requires a PR plus both security checks, admins included. The insecure PR shows **BLOCKED**; clean PRs #2 and #5 merged only after passing | **Pass** |
| L8 | Drift detection before deployment | Manual run → `PENDING_CHANGES` (31 resources declared but not deployed), no false drift, no issue opened | **Pass** |
| L9 | Approved deployment | Reviewer approved `production` → plan SHA-256 `803d178c…` verified against the approved report, signed provenance verified → `Apply complete! 31 added, 0 changed, 0 destroyed` → state sync (0 changes) | **Pass** |
| L9b | Post-deploy verification | 32 live resources re-checked: every policy passed except a **false POL-004** (provider region not resolvable without the plan's variables). Fixed in PR #5 with a regression test | **Pass** (after fix) |
| L9c | Live resource check (AWS CLI) | EC2 `t3.micro` running, no public IP, IMDSv2 required, detailed monitoring; SG allows SSH only from `10.20.0.0/24` and HTTPS inside the VPC; both buckets have all 4 public-access blocks, encryption (KMS / AES256) and versioning; VPC flow logs ACTIVE; KMS customer key enabled | **Pass** |
| L10 | Drift after a console change | `simulate_drift.py open` (SSH 22 from 0.0.0.0/0) → drift run: **DRIFT_DETECTED**, `aws_security_group.app` MODIFIED, HIGH, attribute `ingress`; live policy check **POL-003 violation**; Terraform update linked to the drift; [issue #3](https://github.com/Ganesh30112006/devsecops-terraform-aws-security/issues/3) opened automatically; no AWS change made by the tool | **Pass** |
| L11 | Drift recovery | `simulate_drift.py revert` → drift run: **IN_SYNC** (31 managed, 0 drifted, 0 live violations); issue #3 **closed automatically** with "Infrastructure is back in sync" | **Pass** |
| L12 | Dashboard on real data | `fetch_ci_reports.py` downloaded 16 pipeline reports (scans, 2 deployments, 2 drift checks); dashboard renders every tab without errors: grade A, deployment SUCCEEDED, drift metrics 31 / 1 / 1 | **Pass** |

## 4. Re-running the live checks

```bash
python scripts/simulate_drift.py open      # change AWS outside Terraform
#   Actions -> Drift Detection -> Run workflow   => DRIFT_DETECTED + issue labelled "drift"
python scripts/simulate_drift.py revert
#   Actions -> Drift Detection -> Run workflow   => IN_SYNC, issue closed
python scripts/fetch_ci_reports.py && streamlit run dashboard/app.py
```

## 5. Defects found and fixed during testing

| Defect | Found by | Fix |
|---|---|---|
| Offline plans failed in CI ("No valid credential sources") and silently used real credentials locally | First CI run | Offline mode injects fake keys and disables instance metadata, so it can never use real credentials |
| OIDC login refused | Live test L1 | Trust policy uses GitHub's immutable `sub` prefix (owner and repository IDs) |
| AWS account already had a GitHub OIDC provider | Bootstrap pre-check | `create_oidc_provider = false` reuses it unchanged |
| AMI filter could match the 30 GB ECS image (larger than the 8 GB root volume) | Real-AWS plan review | Filter narrowed to standard AL2023 |
| Deploy role lacked `ec2:MonitorInstances` (needed for detailed monitoring) | Permission review | Added to the deploy role |
| Separate security-group rule resources would have hidden console-added rules from an approved re-deploy | Drift design review | Rules made inline, so Terraform owns the complete rule set |
| Computed attributes would show as false drift right after a deploy | Drift design review | State-only `apply -refresh-only` after each successful apply |
| Windows upper-cases `TF_VAR_*` names when launching from Python | Local regression scenario | `--var-file` option (Linux CI is unaffected) |
| Post-deploy verification reported a false POL-004 (provider region from `var.aws_region` not resolvable) | Live deployment L9b | Applied plan's variables passed to the live check; regression test added (PR #5) |
| Ten "Number of successful checks" notices cluttered the run summary | Run summary review | Plain-text Conftest output in the job log instead of GitHub annotations |
