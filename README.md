# Automated Security Validation, Policy Enforcement and Drift Detection for Terraform on AWS

Engineering Capstone Project-I · B.Tech Computer Science and Information Technology

A DevSecOps system that checks AWS infrastructure written in **Terraform** before it is deployed and keeps checking it afterwards:

- **Checkov** scans the Terraform code for security misconfigurations.
- **OPA + Conftest** evaluate the Terraform *plan* against custom **Rego** policies (Policy-as-Code).
- **GitHub Actions** runs every check on each push and pull request, blocks insecure changes, and deploys only after a reviewer approves a protected environment.
- **Drift detection** compares the Terraform code, the Terraform state and the real AWS resources, on demand and on a schedule. It never changes anything.
- A **Streamlit dashboard** shows the real scan, policy, deployment and drift results.

```mermaid
flowchart LR
    dev[Developer<br/>push / pull request] --> gha
    subgraph gha[GitHub Actions: DevSecOps Pipeline]
        direction LR
        fmt[terraform fmt] --> init[init] --> val[validate] --> plan[plan] --> json[plan JSON]
        val -.-> ck[Checkov<br/>static IaC scan]
        json --> opa[OPA / Conftest<br/>Rego policies]
        ck --> gate{Security gate}
        opa --> gate
    end
    gate -- REJECTED --> block[Pipeline fails<br/>nothing deployed]
    gate -- APPROVED, main only --> approve[Manual approval<br/>environment: production]
    approve --> apply[terraform apply<br/>exact scanned plan] --> aws[(AWS)]
    cron[Schedule / manual] --> drift[Drift detection<br/>refresh-only plan + plan<br/>+ policy re-check] --> aws
    gate --> reports[(JSON reports)]
    apply --> reports
    drift --> reports
    reports --> dash[Streamlit dashboard]
```

## What makes this project different

Most IaC-security projects run one scanner and print its output. This one treats the pipeline itself as a security system:

| Capability | How it works |
|---|---|
| **Two complementary engines** | Checkov scans the source code statically; OPA evaluates the resolved Terraform *plan*, so values coming from variables, defaults and `tfvars` are checked too. The demo shows OPA catching a change Checkov's defaults would miss |
| **Tamper-proof deployments** | The approved plan's SHA-256 is recorded in the security report, and GitHub signs SLSA **build provenance** for it. Before `apply`, the deploy job verifies both, so only the exact bytes that were scanned can reach AWS |
| **Least-privilege, keyless CI** | GitHub OIDC with **immutable subjects** (repository IDs, not names). A read-only *plan* role for PRs, main and drift checks; a separate *deploy* role only the approval-protected `production` environment can assume, limited to approved regions and project-prefixed resources |
| **Security score and grade** | Severity-weighted 0–100 score with an A–F grade. Any open CRITICAL finding caps the grade at D |
| **Compliance mapping** | Results mapped to **CIS AWS Foundations v3.0**, **NIST SP 800-53 Rev. 5** and **ISO/IEC 27001:2022** controls (`config/compliance_map.json`) |
| **Governed exceptions** | Time-limited waivers with approver, justification and a 90-day maximum; they expire automatically ([docs/EXCEPTIONS.md](docs/EXCEPTIONS.md)) |
| **Secrets scanning** | Hard-coded keys and tokens anywhere in the repository block the gate |
| **Destructive-change guard** | POL-008 blocks plans that delete or replace S3 buckets, KMS keys, log groups or databases |
| **Post-deploy verification** | Right after `apply`, the live state is re-checked against every policy |
| **Continuous drift monitoring** | Daily read-only drift detection, live policy re-evaluation and automatic GitHub issues |
| **Supply-chain hardening** | Every GitHub Action pinned to a full commit SHA; Conftest downloads verified by checksum; Terraform providers pinned by lock file |
| **Self-testing controls** | 54 Rego unit tests, 48 Python tests, and a regression test proving the insecure stack is rejected by every mandatory policy on every run |

## Repository layout

| Path | Contents |
|---|---|
| `terraform/environments/secure/` | Deployable AWS stack: VPC, private subnet, flow logs, security group, KMS key, encrypted S3 buckets, least-privilege IAM roles, IMDSv2-only EC2 instance |
| `terraform/environments/insecure/` | Deliberately insecure stack that breaks every mandatory rule. A test fixture only, never deployed |
| `terraform/bootstrap/` | One-time setup: state bucket, GitHub OIDC provider, plan and deploy IAM roles |
| `policies/opa/*.rego` | Eight Rego policies (POL-001 … POL-008) and shared helpers in `lib/` |
| `policies/opa/data/policy_config.json` | Policy settings (approved regions, instance types, mandatory tags, …) and policy metadata |
| `policies/opa/tests/` | Rego unit tests: positive and negative cases for every policy |
| `config/` | Checkov config, Checkov severity map, gate rules, compliance mapping, time-limited exceptions |
| `devsecops/` | Python backend: runs the tools, normalises reports, security gate, drift detection, deployment records |
| `dashboard/` | Streamlit dashboard |
| `.github/workflows/` | `devsecops-pipeline.yml` (validate, scan, gate, deploy) and `drift-detection.yml` (scheduled and manual) |
| `tests/` | Python tests (parsers, gate, drift, dashboard rendering, real Conftest runs) with real tool output as fixtures |
| `examples/insecure-change.tfvars` | Simulates a developer weakening the secure stack |
| `docs/` | `SETUP.md` (GitHub and AWS setup), `DEMO.md` (demonstration script), `TEST_REPORT.md` (test evidence), `VIVA.md` (exam preparation), `EXCEPTIONS.md` (waivers) |
| `scripts/simulate_drift.py` | Makes a real console-style change in AWS (and reverts it) to demonstrate drift detection |

## Mandatory security policies

| ID | Policy | Enforcement | What it checks (in the plan JSON) |
|---|---|---|---|
| POL-001 | Public S3 access | **Block** | Every bucket has a Public Access Block with all 4 settings on; no public canned ACLs or AllUsers grants; no bucket-policy `Allow` for `Principal "*"` without conditions |
| POL-002 | Storage encryption | **Enforce** | Every bucket has an SSE configuration with an approved algorithm; EBS volumes, instance root and EBS block devices, RDS and EFS are encrypted |
| POL-003 | Public SSH access | **Block** | No ingress on 22 or 3389 from `0.0.0.0/0` or `::/0`, including port ranges and all-protocol rules, in all three security-group rule styles |
| POL-004 | Unauthorized AWS region | **Block** | The provider region and every resource's region are in `approved_regions`. Fails closed if the region cannot be determined |
| POL-005 | Missing mandatory tags | **Block** | Every taggable resource has `Project, Environment, Owner, CostCenter, ManagedBy` with non-empty values (after `default_tags`) |
| POL-006 | Unapproved EC2 instance type | **Block** | `aws_instance`, `aws_launch_template` and `aws_spot_instance_request` use an approved type |
| POL-007 | Excessive IAM permissions | **Block** | No `Allow` of `Action "*"`, `service:*` on `Resource "*"`, or `NotAction`; no AdministratorAccess, PowerUserAccess or IAMFullAccess attachments; no trust policy any principal can assume |
| POL-008 | Destroying critical resources (extra) | **Block** | No plan may delete or replace S3 buckets, KMS keys, log groups, databases or file systems (`protected_resource_types`); intended removals need a time-limited exception |

The settings are configurable in `policies/opa/data/policy_config.json`. For example, adding `"eu-west-1"` to `approved_regions` allows that region without changing any Rego. Each violation says which policy failed, which resource, why, and how to fix it. Passing resources are listed too, with the reason they passed.

Checkov adds over 90 built-in checks for this stack: logging, versioning, IMDSv2, flow logs, KMS rotation and more. In the secure stack, every check Checkov does not apply is an inline `#checkov:skip=<ID>:<reason>` comment, so each accepted risk is code-reviewed and shown with its reason in the reports.

## Run it on any laptop (one click)

No AWS account, admin rights or manual tool installs needed. The launcher creates `.venv`, downloads pinned Terraform and Conftest into `.tools/` (SHA-256 verified), runs the offline demo and opens the dashboard at http://localhost:8501.

1. Download the project: **Code → Download ZIP** on GitHub and extract it (or `git clone`).
2. Run it:
   - **Windows**: double-click `run.bat`. If Python 3.10+ is missing, it installs it with `winget`.
   - **Linux / macOS / GitHub Codespaces**: `bash run.sh`
3. The first run takes about 5 minutes (package downloads). Later runs start in seconds. Press `Ctrl+C` to stop.

Skip the demo and open only the dashboard: `run.bat -SkipDemo` or `bash run.sh --skip-demo`.

## Quick start (local, no AWS account needed)

Requirements: Python 3.10+, [Terraform](https://developer.hashicorp.com/terraform/install) ≥ 1.6, [Conftest](https://www.conftest.dev/install/). Checkov is installed from `requirements.txt`.

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate      Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt

# Check that everything is installed (prints how to fix anything missing)
python -m devsecops doctor

# Run all three demonstration scenarios and compare them in one table
python -m devsecops demo

# Or run scenarios one by one. Secure stack: gate APPROVED, grade A
python -m devsecops scan --env secure --offline

# Scan the insecure stack: gate REJECTED by Checkov and all 7 OPA policies
python -m devsecops scan --env insecure --offline --no-fail

# Simulate a developer opening SSH to the internet in the secure stack: REJECTED
python -m devsecops scan --env secure --offline --var-file examples/insecure-change.tfvars --no-fail

# Dashboard (reads reports/history/*.json; has a "Run offline scan" button)
streamlit run dashboard/app.py
```

`--offline` builds a complete Terraform plan without AWS credentials, so every security check runs, but the plan can never be applied. With AWS credentials, leave out `--offline` and pass `--backend-config backend.hcl`.

Each scan writes:

- `reports/latest/<env>/security_report.json`: the unified report (Terraform steps, Checkov findings, OPA results, inventory, gate decision)
- `reports/latest/<env>/summary.md`: the Markdown summary, also used for the PR comment
- `reports/history/scan-<run-id>-<env>.json`: history for the dashboard
- `reports/raw/<env>/`: raw `plan.json`, `checkov.json` and `conftest.json`

### Commands

| Command | Purpose |
|---|---|
| `python -m devsecops doctor` | Check Terraform, Conftest, Checkov and configuration; print how to fix problems |
| `python -m devsecops demo` | Run the secure, insecure and weakened-secure scenarios offline and compare them |
| `python -m devsecops scan --env secure [--offline] [--var-file f]` | fmt → init → validate → plan → plan JSON → Checkov → secrets scan → Conftest → score, compliance, exceptions → gate |
| `python -m devsecops verify-plan --report r --plan f` | Refuse a plan whose SHA-256 differs from the approved one |
| `python -m devsecops gate --report <file>` | Print the decision; exit 1 when REJECTED |
| `python -m devsecops drift --env secure --backend-config backend.hcl` | Read-only drift detection (exit 2 with `--fail-on-drift`) |
| `python -m devsecops record-deployment --env secure --status SUCCEEDED ...` | Store a deployment record (used by the pipeline) |
| `python -m devsecops report ...` | Build the report from CI step artifacts (used by the pipeline) |
| `python -m devsecops expect-rejected --report <file>` | Regression test: the insecure stack must fail every policy |
| `python scripts/fetch_ci_reports.py` | Download pipeline reports into `reports/history` for the dashboard |

## CI/CD pipeline

`.github/workflows/devsecops-pipeline.yml` runs on every push to `main`, every pull request and on demand.

1. **Policy and gate self-tests**: `conftest verify` (Rego unit tests), `pytest`, and a check that the insecure stack is rejected by every policy. If someone weakens a policy so it stops catching the insecure stack, this job fails.
2. **Security validation**: `terraform fmt -check`, `init`, `validate`, `plan`, `show -json`, then Checkov (JSON, CLI and SARIF to GitHub code scanning) and Conftest. `python -m devsecops report` combines the results, posts a summary comment on the pull request, uploads the report artifact, and the **Enforce security gate** step fails the job when the decision is `REJECTED`.
3. **Deploy**: runs only on push to `main`, with the gate `APPROVED` and a plan built against real AWS. It is bound to the protected GitHub environment **`production`**, so it waits for a required reviewer. It applies the exact plan file that was scanned. Terraform refuses a stale plan, so nothing unscanned can be applied. The outcome is recorded as a deployment record.

Pull requests never deploy. Pushes that the gate rejects are recorded as `BLOCKED` deployments. Without AWS configured (or for fork pull requests), the pipeline still runs every check with an offline plan and simply has nothing to deploy.

## Drift detection

`python -m devsecops drift` and `.github/workflows/drift-detection.yml` (daily at 07:00 IST and on demand):

1. `terraform plan -refresh-only` finds resources **changed or deleted outside Terraform**, with attribute-level before and after values.
2. `terraform plan` lists what Terraform would have to change to make AWS match the code.
3. The refreshed live resources are **re-checked against the same OPA policies**. For example, SSH opened in the AWS console shows up as a POL-003 violation in live infrastructure.

Each drifted resource gets a severity (HIGH when security-relevant attributes changed or the resource was deleted) and a recommended corrective action. The workflow opens or updates a GitHub issue labelled `drift` and closes it once the infrastructure is back in sync. Drift detection **never** runs `apply`, and it deletes its saved plan files. Status values are `IN_SYNC`, `PENDING_CHANGES`, `DRIFT_DETECTED` and `ERROR`.

Limitation: Terraform only sees resources in its state. Resources created in AWS outside Terraform are not reported.

## Dashboard

`streamlit run dashboard/app.py` has these tabs:

- **Overview**: gate decision, status cards, pass/fail chart, failures by severity, one pass/fail indicator per policy, deployment and drift status
- **Checkov findings**: filterable table with severity, file and lines, fix and documentation link
- **Policy-as-Code (OPA)**: per-policy results chart and table, and why each resource passed or failed
- **Infrastructure**: resources from the last deployment's state, or from the plan if nothing is deployed yet
- **Deployments**: history and timeline (SUCCEEDED, BLOCKED, FAILED)
- **Drift detection**: latest status, drifted resources with changed attributes and recommended actions, live policy violations, history
- **History**: passed and failed checks over time, all scans

Every number comes from report files. With no reports, the dashboard shows how to generate them instead of any figures. Checkov severities come from `config/checkov_severity.json`, because open-source Checkov returns no severity without a Prisma Cloud key. They are labelled `project-map` so they are never mistaken for tool output.

## Tests

```bash
conftest verify -p policies/opa --data policies/opa/data   # 54 Rego unit tests
python -m pytest                                          # 48 Python tests
```

## Setting up GitHub and AWS

See [docs/SETUP.md](docs/SETUP.md). In short: run `terraform/bootstrap` once, set the repository variables it outputs, create the `production` environment with required reviewers, and protect `main` with the pipeline's checks.
