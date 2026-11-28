# Viva and exam preparation

## Project in one minute

Cloud misconfigurations (public buckets, open SSH, admin IAM) are a leading cause of cloud breaches. This project stops them **before** they reach AWS and keeps watching **after** deployment. Every Terraform change goes through a GitHub Actions pipeline. Checkov scans the code, and OPA/Conftest evaluates the Terraform plan against 8 custom Rego policies. A security gate approves or rejects the change. Approved changes deploy only after a human approves the protected `production` environment, and only the exact plan that was scanned can be applied. Afterwards, the live infrastructure is re-checked and a daily drift job compares code, state and AWS. A Streamlit dashboard shows every result.

## Live demo order (about 10 minutes)

1. `python -m devsecops doctor`: all tools ready.
2. `python -m devsecops demo`: secure **A / APPROVED**, insecure **F / REJECTED**, weakened secure **D / REJECTED**.
3. `streamlit run dashboard/app.py`: Overview (grade, gate, policy indicators), OPA tab (why each resource passed or failed), Compliance tab (CIS/NIST/ISO).
4. GitHub → Actions: a green pipeline run, the waiting/approved **Deploy** job, the plan attestation.
5. GitHub → PR #1: rejected insecure change with the bot's explanation; merge is **blocked**.
6. Drift: `python scripts/simulate_drift.py open` → run **Drift Detection** → DRIFT_DETECTED and a GitHub issue → `revert` → IN_SYNC.

## Likely questions

**Why both Checkov and OPA?**
Checkov has hundreds of ready-made checks and scans source code, but it sees variables only as their defaults. OPA evaluates the Terraform *plan*, where every variable, `tfvars` file and default tag is already resolved, and it lets us write organisation-specific rules (approved regions, instance types, mandatory tags). The demo shows a `tfvars` change that the plan-level policies catch.

**What is Policy-as-Code, and why Rego?**
Security rules stored as version-controlled code, reviewed in pull requests, unit-tested and applied automatically, instead of a PDF checklist. Rego is OPA's declarative language: a rule says *what* makes a configuration non-compliant. The settings (regions, instance types, tags) live in `policy_config.json`, so changing them doesn't need new code.

**How does the gate decide?**
`config/gate.json`: the deployment is rejected if `terraform fmt`, `validate` or `plan` failed, any Checkov check failed (all severities block by default), any hard-coded secret was found, or any OPA policy with enforcement `block` failed. Missing results also mean reject: the gate *fails closed*.

**How do you stop someone deploying something that was not scanned?**
Four layers:
1. Branch protection: changes reach `main` only through a PR with both security checks passing, admins included.
2. The deploy job needs a reviewer to approve the `production` environment.
3. The plan file's SHA-256 must equal the fingerprint in the APPROVED report.
4. GitHub's signed build provenance must prove this workflow produced the plan.

Terraform also refuses a stale plan if the state changed after the scan.

**Where are the AWS keys?**
There are none. GitHub Actions gets short-lived credentials through **OIDC**. The trust policy checks the token's `sub` claim, which uses GitHub's *immutable* format (owner and repository IDs), so a re-created repository with the same name can't assume the roles. The plan role is read-only; the deploy role can be assumed only by the `production` environment, only in approved regions, and only for `devsecops-capstone-*` resources.

**What is infrastructure drift, and how do you detect it?**
A difference between the code, the Terraform state and the real AWS resources, for example a rule added in the console. `terraform plan -refresh-only` compares the state with AWS (`resource_drift`). A normal `plan` shows what Terraform would change to match the code. The refreshed live resources are also re-checked against the OPA policies, so drift that *creates a security problem* is flagged as a policy violation. Detection never applies anything; it reports, recommends an action and opens a GitHub issue.

**Why not auto-fix drift?**
The change might be a legitimate emergency fix, or the sign of an attacker. Overwriting it automatically could break production or destroy evidence. The safe flow is to investigate (CloudTrail), then either codify the change in Terraform through a PR or restore the declared state through the approved pipeline.

**What is the offline plan mode?**
For pull requests from forks, or machines without AWS access, the pipeline still builds a complete plan using fake credentials and skipped account lookups. Every security check runs on it, but such a plan can never be applied: the deploy job requires a plan built against real AWS.

**How is the security score calculated?**
A severity-weighted pass rate (CRITICAL 10, HIGH 5, MEDIUM 3, LOW 1) over Checkov checks and OPA resource evaluations. Grades: A ≥ 95, B ≥ 85, C ≥ 70, D ≥ 50, F below. **Any open CRITICAL finding caps the grade at D**, so one open SSH port can't hide behind 140 passing checks.

**What are policy exceptions?**
Time-limited waivers in `config/exceptions.json`, each with an approver, a justification and an expiry at most 90 days ahead. A waived finding is shown as WAIVED, not hidden. Expired or malformed entries stop working automatically, and changes to the file need code-owner review.

**What does POL-008 add?**
Reliability. A plan that deletes or replaces an S3 bucket, KMS key, log group or database is blocked, because a renamed resource or a changed immutable argument can silently destroy data.

**How do you know the policies themselves are correct?**
54 Rego unit tests with positive and negative cases, Python tests that run the real policies on real plans, and a CI regression test that fails if the deliberately insecure stack is ever approved.

**Limitations?**
Resources created entirely outside Terraform aren't in the state, so drift detection can't see them (AWS Config could cover that). The compliance mapping is indicative, not a certification. Checkov severities come from a project-maintained map, because open-source Checkov doesn't provide them.

**Future scope?**
AWS Config / Security Hub integration for unmanaged resources, Infracost cost policies, multiple environments (dev/stage/prod) with promotion, Slack or e-mail alerts, and automatic pull requests that codify approved drift.

## Key terms

| Term | Meaning |
|---|---|
| IaC | Infrastructure as Code: infrastructure defined in version-controlled files (Terraform HCL) |
| Plan JSON | `terraform show -json tfplan`: the exact changes Terraform will make, used as OPA input |
| Shift-left security | Finding problems at code review time instead of in production |
| OIDC | OpenID Connect: GitHub proves the workflow's identity to AWS, which returns temporary credentials |
| SLSA provenance | A signed statement of which workflow built an artifact, from which commit |
| Fail closed | When a check cannot run, the answer is "reject", never "allow" |
| Least privilege | Each identity gets only the permissions it needs |
