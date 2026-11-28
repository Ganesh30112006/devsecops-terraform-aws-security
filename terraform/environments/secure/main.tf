data "aws_caller_identity" "current" {
  count = var.offline_plan ? 0 : 1
}

data "aws_ami" "al2023" {
  count       = var.ami_id == null && !var.offline_plan ? 1 : 0
  most_recent = true
  owners      = ["amazon"]

  filter {
    name = "name"
    # Standard AL2023 only (excludes the minimal and ECS-optimised variants).
    values = ["al2023-ami-2023.*-kernel-*-x86_64"]
  }
}

locals {
  name_prefix = "${var.project}-${var.environment}"

  # In offline mode there is no AWS account to ask, so a placeholder ID is
  # used. It only affects names/ARNs inside a plan that is never applied.
  account_id = var.offline_plan ? "000000000000" : data.aws_caller_identity.current[0].account_id
  ami_id     = var.ami_id != null ? var.ami_id : (var.offline_plan ? "ami-00000000000000000" : data.aws_ami.al2023[0].id)

  mandatory_tags = {
    Project     = var.project
    Environment = var.environment
    Owner       = var.owner
    CostCenter  = var.cost_center
    ManagedBy   = "Terraform"
  }

  # Names and ARNs are built from known values (not computed attributes) so
  # that IAM policy documents are fully known in the plan and can be checked
  # by OPA before anything is created.
  data_bucket_name = "${local.name_prefix}-data-${local.account_id}-${var.aws_region}"
  logs_bucket_name = "${local.name_prefix}-access-logs-${local.account_id}-${var.aws_region}"
  data_bucket_arn  = "arn:aws:s3:::${local.data_bucket_name}"
  logs_bucket_arn  = "arn:aws:s3:::${local.logs_bucket_name}"
  flow_log_group   = "/aws/vpc/${local.name_prefix}/flow-logs"
  flow_log_arn     = "arn:aws:logs:${var.aws_region}:${local.account_id}:log-group:${local.flow_log_group}"
}
