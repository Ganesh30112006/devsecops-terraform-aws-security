terraform {
  required_version = ">= 1.6.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }

  # Remote state is required for real deployments and drift detection.
  # The bucket/key/region are supplied at init time with -backend-config
  # (see .github/workflows and terraform/bootstrap). For offline security
  # scans the runner initialises with -backend=false and a local override.
  backend "s3" {}
}
