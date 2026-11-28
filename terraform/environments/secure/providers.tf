provider "aws" {
  region = var.aws_region

  # offline_plan = true lets the pipeline build a full plan (for Checkov and
  # OPA) without AWS credentials, e.g. on pull requests from forks. A plan
  # built this way can never be applied: the deploy job only runs when the
  # pipeline authenticated to AWS through OIDC.
  skip_credentials_validation = var.offline_plan
  skip_requesting_account_id  = var.offline_plan
  skip_metadata_api_check     = var.offline_plan

  # Mandatory tags are applied to every taggable resource from one place.
  default_tags {
    tags = local.mandatory_tags
  }
}
