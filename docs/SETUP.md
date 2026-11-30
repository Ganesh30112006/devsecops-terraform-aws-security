# GitHub and AWS setup

The pipeline works without any of this: it then runs every check with an offline plan and deploys nothing. Follow these steps to enable real plans, deployment and drift detection.

> **Cost note:** the secure stack creates one `t3.micro` instance, one KMS key (about USD 1/month), two small S3 buckets and a CloudWatch log group. Destroy it after the demo (see the end of this guide).

## 1. Push the project to GitHub

```bash
git init -b main
git add .
git commit -m "DevSecOps capstone project"
git remote add origin https://github.com/<owner>/<repo>.git
git push -u origin main
```

## 2. Bootstrap AWS (once, as an administrator)

Run this with an AWS identity allowed to create IAM roles and S3 buckets:

```bash
cd terraform/bootstrap
terraform init
terraform apply -var="github_repository=<owner>/<repo>"
terraform output github_variables
```

GitHub may issue **immutable OIDC subjects** (they include the owner and repository IDs, so a
re-created repository with the same name cannot take over the roles). Check with
`gh api repos/<owner>/<repo>/actions/oidc/customization/sub`; if `use_immutable_subject` is true,
add `-var="github_subject_prefix=<sub_claim_prefix>"`.

If the account already has a GitHub OIDC provider (`aws iam list-open-id-connect-providers`), add
`-var="create_oidc_provider=false"` to reuse it unchanged.

This creates:

| Resource | Purpose |
|---|---|
| S3 bucket `devsecops-capstone-tfstate-<account>` | Remote Terraform state: versioned, KMS-encrypted, private, TLS-only. Locking uses S3 lock files (`use_lockfile = true`) |
| GitHub OIDC identity provider | GitHub Actions gets short-lived AWS credentials. No access keys are stored in GitHub |
| Role `devsecops-capstone-github-plan` | Read-only plus state access. Can be assumed by pull requests and by `main` (validation and drift detection) |
| Role `devsecops-capstone-github-deploy` | Can change project resources, limited to approved regions and `devsecops-capstone-*` names. Can **only** be assumed by jobs in the `production` environment |

Keep the bootstrap state file (`terraform/bootstrap/terraform.tfstate`) safe. It is git-ignored.

## 3. Repository variables

In **Settings → Secrets and variables → Actions → Variables**, add the values from `terraform output github_variables`:

| Variable | Example |
|---|---|
| `AWS_ROLE_ARN` | `arn:aws:iam::123456789012:role/devsecops-capstone-github-plan` |
| `AWS_DEPLOY_ROLE_ARN` | `arn:aws:iam::123456789012:role/devsecops-capstone-github-deploy` |
| `AWS_REGION` | `ap-south-1` |
| `TF_STATE_BUCKET` | `devsecops-capstone-tfstate-123456789012` |
| `TF_STATE_KEY` | `devsecops/secure/terraform.tfstate` |

None of these are secrets. Use variables, not secrets.

## 4. Protected deployment environment

In **Settings → Environments → New environment**, create `production`:

- **Required reviewers**: add yourself and/or your guide. The deploy job pauses until one of them approves.
- **Deployment branches**: *Selected branches* → `main`.
- Optional: enable **Prevent self-review** when there are at least two reviewers.

## 5. Branch protection

In **Settings → Branches → Add rule** for `main`:

- Require a pull request before merging.
- Require status checks to pass: **Policy and gate self-tests** and **Security validation (pull_request)**.
- Do not allow bypassing the above settings.

With this in place, an insecure change cannot be merged, and nothing reaches AWS without passing the gate and getting a manual approval.

## 6. First deployment

Push to `main`, or run **Actions → DevSecOps Pipeline → Run workflow** with branch `main`. The pipeline plans against AWS, the gate approves, and the **Deploy to AWS** job waits for approval. Click **Review deployments → Approve**. After the apply, the deployment record and the deployed resources appear in the artifacts and, after `python scripts/fetch_ci_reports.py`, in the dashboard.

### Letting a teammate deploy

A collaborator with **Write** access can deploy without any AWS credentials: GitHub Actions gets short-lived credentials through OIDC.

1. **Settings → Collaborators → Add people**, role **Write**.
2. **Settings → Environments → production → Required reviewers**: add the teammate so they can approve deployments.
3. The teammate opens **Actions → DevSecOps Pipeline → Run workflow** (branch `main`), waits for the security gate, then clicks **Review deployments → production → Approve and deploy**.

Pull requests and other branches can never deploy, and a plan the gate rejects is never applied.

## 7. Drift detection

The **Drift Detection** workflow runs daily at 01:30 UTC. Run it on demand from **Actions → Drift Detection → Run workflow**. Locally, with AWS credentials:

```bash
cd terraform/environments/secure
printf 'bucket = "<state bucket>"\nkey = "devsecops/secure/terraform.tfstate"\nregion = "ap-south-1"\nencrypt = true\nuse_lockfile = true\n' > backend.hcl
cd ../../..
python -m devsecops drift --env secure --backend-config backend.hcl
```

## 8. Clean up after the demo

```bash
cd terraform/environments/secure
terraform init -backend-config=backend.hcl
terraform destroy
```

The KMS key is scheduled for deletion after 30 days. Destroy the bootstrap last (`cd terraform/bootstrap && terraform destroy`). The state bucket must be empty first, including its object versions.
