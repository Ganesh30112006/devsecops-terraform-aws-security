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
| L6 | Insecure pull request ([PR #1](https://github.com/Ganesh30112006/devsecops-terraform-aws-security/pull/1)) | `admin_cidr = 0.0.0.0/0`: real-AWS plan → **REJECTED** (Checkov CKV_AWS_24 + OPA POL-003), bot comment explains the fix, deploy skipped | **Pass** |
| L7 | Branch protection | `main` requires a PR plus both security checks, admins included. PR #1 shows **BLOCKED** | **Pass** |
| L8 | Drift detection before deployment | Manual run → `PENDING_CHANGES` (31 resources declared but not deployed), no false drift, no issue opened | **Pass** |
| L9 | Approved deployment, plan fingerprint and attestation verification, post-deploy verification | Run after a reviewer approves the deployment | See section 4 |
| L10 | Drift after a console change (`scripts/simulate_drift.py open`) → `DRIFT_DETECTED`, live POL-003 violation, GitHub issue; `revert` → `IN_SYNC`, issue closed | Run after deployment | See section 4 |

## 4. Post-deployment checks (run after approving the deployment)

```bash
# L9: in the deploy job log, confirm: "Plan verified: SHA-256 ... matches", the attestation is
#     verified, terraform apply succeeds, and "Post-deploy verification ...: PASS".
# L10:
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
