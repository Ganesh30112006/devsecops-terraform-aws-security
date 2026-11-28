# =============================================================================
# One-time bootstrap, run manually by an AWS administrator (local state):
#   - S3 bucket for Terraform remote state (encrypted, versioned, private)
#   - GitHub Actions OIDC identity provider (no long-lived AWS keys in GitHub)
#   - "plan" role:   read-only + state access, for PRs, main and drift checks
#   - "deploy" role: change permissions, ONLY for jobs running in the protected
#                    GitHub environment "production" (i.e. after manual approval)
#
#   cd terraform/bootstrap
#   terraform init
#   terraform apply -var="github_repository=<owner>/<repo>"
# =============================================================================

terraform {
  required_version = ">= 1.6.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

variable "aws_region" {
  description = "Region for the state bucket (must be an approved region)."
  type        = string
  default     = "ap-south-1"
}

variable "github_repository" {
  description = "GitHub repository allowed to assume the roles, as owner/name."
  type        = string

  validation {
    condition     = can(regex("^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", var.github_repository))
    error_message = "Use the form owner/repository."
  }
}

variable "github_subject_prefix" {
  description = <<-EOT
    Prefix of the OIDC "sub" claim GitHub issues for this repository. Repositories using
    immutable subjects send "repo:<owner>@<owner-id>/<repo>@<repo-id>"; read it with
    gh api repos/<owner>/<repo>/actions/oidc/customization/sub (field sub_claim_prefix).
    Defaults to "repo:<github_repository>".
  EOT
  type        = string
  default     = null
}

variable "project" {
  description = "Project name prefix; the deploy role may only manage resources with this prefix."
  type        = string
  default     = "devsecops-capstone"
}

variable "create_oidc_provider" {
  description = "Create the GitHub OIDC provider. Set false when the account already has one (only one per URL is allowed)."
  type        = bool
  default     = true
}

variable "approved_regions" {
  description = "Regions the deploy role may act in (keep in sync with policies/opa/data/policy_config.json)."
  type        = list(string)
  default     = ["ap-south-1", "us-east-1"]
}

provider "aws" {
  region = var.aws_region
  default_tags {
    tags = {
      Project     = var.project
      Environment = "shared"
      Owner       = "platform-admin"
      CostCenter  = "CSE-CAPSTONE-1"
      ManagedBy   = "Terraform"
    }
  }
}

data "aws_caller_identity" "current" {}

locals {
  account_id   = data.aws_caller_identity.current.account_id
  state_bucket = "${var.project}-tfstate-${local.account_id}"
  oidc_host    = "token.actions.githubusercontent.com"
  subject      = coalesce(var.github_subject_prefix, "repo:${var.github_repository}")
}

# --- Remote state bucket -------------------------------------------------------
resource "aws_s3_bucket" "state" {
  bucket = local.state_bucket
}

resource "aws_s3_bucket_public_access_block" "state" {
  bucket                  = aws_s3_bucket.state.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "state" {
  bucket = aws_s3_bucket.state.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "state" {
  bucket = aws_s3_bucket.state.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "state" {
  bucket = aws_s3_bucket.state.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_policy" "state" {
  bucket = aws_s3_bucket.state.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.state.arn, "${aws_s3_bucket.state.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
  depends_on = [aws_s3_bucket_public_access_block.state]
}

# --- GitHub OIDC --------------------------------------------------------------
resource "aws_iam_openid_connect_provider" "github" {
  count          = var.create_oidc_provider ? 1 : 0
  url            = "https://${local.oidc_host}"
  client_id_list = ["sts.amazonaws.com"]
}

# Reuse an existing provider (it is left unchanged).
data "aws_iam_openid_connect_provider" "github" {
  count = var.create_oidc_provider ? 0 : 1
  url   = "https://${local.oidc_host}"
}

locals {
  oidc_provider_arn = var.create_oidc_provider ? aws_iam_openid_connect_provider.github[0].arn : data.aws_iam_openid_connect_provider.github[0].arn
}

locals {
  state_access = {
    Sid      = "TerraformState"
    Effect   = "Allow"
    Action   = ["s3:ListBucket", "s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
    Resource = [aws_s3_bucket.state.arn, "${aws_s3_bucket.state.arn}/devsecops/*"]
  }
}

# Plan role: pull requests, pushes to main, scheduled drift checks.
resource "aws_iam_role" "plan" {
  name        = "${var.project}-github-plan"
  description = "GitHub Actions: terraform plan and drift detection (read-only)"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = local.oidc_provider_arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = { "${local.oidc_host}:aud" = "sts.amazonaws.com" }
        StringLike = { "${local.oidc_host}:sub" = [
          "${local.subject}:ref:refs/heads/main",
          "${local.subject}:pull_request",
        ] }
      }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "plan_read_only" {
  role       = aws_iam_role.plan.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

resource "aws_iam_role_policy" "plan_state" {
  name   = "terraform-state"
  role   = aws_iam_role.plan.id
  policy = jsonencode({ Version = "2012-10-17", Statement = [local.state_access] })
}

# Deploy role: only the "production" environment (gated by required reviewers).
resource "aws_iam_role" "deploy" {
  name        = "${var.project}-github-deploy"
  description = "GitHub Actions: terraform apply after manual approval"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = local.oidc_provider_arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "${local.oidc_host}:aud" = "sts.amazonaws.com"
          "${local.oidc_host}:sub" = "${local.subject}:environment:production"
        }
      }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "deploy_read_only" {
  role       = aws_iam_role.deploy.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

resource "aws_iam_role_policy" "deploy" {
  name = "deploy-project-resources"
  role = aws_iam_role.deploy.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      local.state_access,
      {
        Sid    = "NetworkAndCompute"
        Effect = "Allow"
        Action = [
          "ec2:Create*", "ec2:Delete*", "ec2:Modify*", "ec2:Associate*", "ec2:Disassociate*",
          "ec2:Authorize*", "ec2:Revoke*", "ec2:Update*", "ec2:Replace*", "ec2:Attach*", "ec2:Detach*",
          "ec2:RunInstances", "ec2:StartInstances", "ec2:StopInstances", "ec2:TerminateInstances",
          "ec2:MonitorInstances", "ec2:UnmonitorInstances",
        ]
        Resource  = "*"
        Condition = { StringEquals = { "aws:RequestedRegion" = var.approved_regions } }
      },
      {
        Sid      = "ProjectBuckets"
        Effect   = "Allow"
        Action   = ["s3:Create*", "s3:Delete*", "s3:Put*", "s3:Get*", "s3:List*"]
        Resource = ["arn:aws:s3:::${var.project}-*", "arn:aws:s3:::${var.project}-*/*"]
      },
      {
        Sid    = "ProjectRoles"
        Effect = "Allow"
        Action = [
          "iam:CreateRole", "iam:DeleteRole", "iam:UpdateRole", "iam:UpdateAssumeRolePolicy", "iam:TagRole", "iam:UntagRole",
          "iam:PutRolePolicy", "iam:DeleteRolePolicy", "iam:PassRole",
          "iam:CreateInstanceProfile", "iam:DeleteInstanceProfile", "iam:AddRoleToInstanceProfile",
          "iam:RemoveRoleFromInstanceProfile", "iam:TagInstanceProfile", "iam:UntagInstanceProfile",
        ]
        Resource = [
          "arn:aws:iam::${local.account_id}:role/${var.project}-*",
          "arn:aws:iam::${local.account_id}:instance-profile/${var.project}-*",
        ]
      },
      {
        Sid    = "KeysAndLogs"
        Effect = "Allow"
        Action = [
          "kms:CreateKey", "kms:CreateAlias", "kms:DeleteAlias", "kms:UpdateAlias", "kms:TagResource", "kms:UntagResource",
          "kms:PutKeyPolicy", "kms:EnableKeyRotation", "kms:ScheduleKeyDeletion", "kms:UpdateKeyDescription",
          "kms:CreateGrant", "kms:Decrypt", "kms:Encrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:DescribeKey",
          "logs:CreateLogGroup", "logs:DeleteLogGroup", "logs:PutRetentionPolicy", "logs:AssociateKmsKey",
          "logs:TagResource", "logs:UntagResource", "logs:TagLogGroup",
        ]
        Resource  = "*"
        Condition = { StringEquals = { "aws:RequestedRegion" = var.approved_regions } }
      },
    ]
  })
}

output "github_variables" {
  description = "Set these as GitHub repository variables (Settings > Secrets and variables > Actions > Variables)."
  value = {
    AWS_ROLE_ARN        = aws_iam_role.plan.arn
    AWS_DEPLOY_ROLE_ARN = aws_iam_role.deploy.arn
    AWS_REGION          = var.aws_region
    TF_STATE_BUCKET     = aws_s3_bucket.state.bucket
    TF_STATE_KEY        = "devsecops/secure/terraform.tfstate"
  }
}
