# =============================================================================
# DELIBERATELY INSECURE CONFIGURATION - TEST FIXTURE ONLY, NEVER DEPLOY.
#
# Every resource here violates at least one mandatory security rule so the
# pipeline can prove that Checkov and OPA/Conftest reject it. The CI workflow
# scans this directory and FAILS if it is ever accepted. It has no backend and
# the deploy job never targets it.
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
  description = "VIOLATION POL-004: eu-west-3 is not in the approved region list."
  type        = string
  default     = "eu-west-3"
}

variable "offline_plan" {
  description = "Build the plan without contacting AWS."
  type        = bool
  default     = true
}

# VIOLATION POL-005: no default_tags, so resources miss the mandatory tags.
provider "aws" {
  region                      = var.aws_region
  skip_credentials_validation = var.offline_plan
  skip_requesting_account_id  = var.offline_plan
  skip_metadata_api_check     = var.offline_plan
}

# --- Networking --------------------------------------------------------------
resource "aws_vpc" "legacy" {
  cidr_block = "10.99.0.0/16"
}

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.legacy.id
  cidr_block              = "10.99.1.0/24"
  map_public_ip_on_launch = true
}

# VIOLATION POL-003: SSH and RDP open to the whole internet (IPv4 and IPv6).
resource "aws_security_group" "open_admin" {
  name        = "open-admin"
  description = "Allows admin access from anywhere"
  vpc_id      = aws_vpc.legacy.id

  ingress {
    description = "SSH from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description      = "RDP from anywhere"
    from_port        = 3389
    to_port          = 3389
    protocol         = "tcp"
    ipv6_cidr_blocks = ["::/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "open-admin" }
}

# VIOLATION POL-003: standalone rule opening every port (includes 22).
resource "aws_security_group_rule" "all_traffic" {
  type              = "ingress"
  security_group_id = aws_security_group.open_admin.id
  from_port         = 0
  to_port           = 65535
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
}

# --- Storage -----------------------------------------------------------------
# VIOLATION POL-001 + POL-002: public bucket, no public access block,
# no server-side encryption configuration.
resource "aws_s3_bucket" "public_assets" {
  bucket = "insecure-public-assets-demo-000000000000"
}

resource "aws_s3_bucket_ownership_controls" "public_assets" {
  bucket = aws_s3_bucket.public_assets.id

  rule {
    object_ownership = "ObjectWriter"
  }
}

# VIOLATION POL-001: public-read ACL.
resource "aws_s3_bucket_acl" "public_assets" {
  bucket = aws_s3_bucket.public_assets.id
  acl    = "public-read"

  depends_on = [aws_s3_bucket_ownership_controls.public_assets]
}

# VIOLATION POL-001: anyone on the internet may read every object.
resource "aws_s3_bucket_policy" "public_assets" {
  bucket = aws_s3_bucket.public_assets.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "PublicRead"
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:GetObject"
        Resource  = "arn:aws:s3:::insecure-public-assets-demo-000000000000/*"
      }
    ]
  })
}

# VIOLATION POL-001: a public access block that blocks nothing.
resource "aws_s3_bucket" "backups" {
  bucket = "insecure-backups-demo-000000000000"
}

resource "aws_s3_bucket_public_access_block" "backups" {
  bucket                  = aws_s3_bucket.backups.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

# VIOLATION POL-002: unencrypted EBS volume.
resource "aws_ebs_volume" "scratch" {
  availability_zone = "${var.aws_region}a"
  size              = 20
  encrypted         = false
}

# --- Compute -----------------------------------------------------------------
# VIOLATION POL-006: m5.4xlarge is not an approved instance type.
# VIOLATION POL-002: unencrypted root volume.
resource "aws_instance" "web" {
  ami                         = "ami-00000000000000000"
  instance_type               = "m5.4xlarge"
  subnet_id                   = aws_subnet.public.id
  vpc_security_group_ids      = [aws_security_group.open_admin.id]
  associate_public_ip_address = true

  root_block_device {
    volume_size = 100
    encrypted   = false
  }
}

# --- IAM -----------------------------------------------------------------------
# VIOLATION POL-007: full administrator access through a wildcard policy.
resource "aws_iam_policy" "god_mode" {
  name        = "insecure-god-mode"
  description = "Allows every action on every resource"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}

# VIOLATION POL-007: role that anyone (any AWS principal) can assume.
resource "aws_iam_role" "ci" {
  name = "insecure-ci-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { AWS = "*" }
        Action    = "sts:AssumeRole"
      }
    ]
  })
}

# VIOLATION POL-007: AWS-managed AdministratorAccess attached to the role.
resource "aws_iam_role_policy_attachment" "ci_admin" {
  role       = aws_iam_role.ci.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

resource "aws_iam_role_policy_attachment" "ci_god_mode" {
  role       = aws_iam_role.ci.name
  policy_arn = aws_iam_policy.god_mode.arn
}

# VIOLATION POL-007: service-wide wildcard (s3:*) on every resource.
resource "aws_iam_user" "deployer" {
  name = "insecure-deployer"
}

resource "aws_iam_user_policy" "deployer_s3" {
  name = "s3-everything"
  user = aws_iam_user.deployer.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:*", "ec2:DescribeInstances"]
        Resource = "*"
      }
    ]
  })
}
