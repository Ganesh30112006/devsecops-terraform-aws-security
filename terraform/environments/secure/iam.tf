# ---------------------------------------------------------------------------
# Application instance role: read-only access to its own data bucket.
# ---------------------------------------------------------------------------
resource "aws_iam_role" "app" {
  name        = "${local.name_prefix}-app-role"
  description = "Role assumed by the application EC2 instance"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "ec2.amazonaws.com" }
        Action    = "sts:AssumeRole"
      }
    ]
  })
}

resource "aws_iam_role_policy" "app_read_data" {
  name = "read-application-data"
  role = aws_iam_role.app.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ListDataBucket"
        Effect   = "Allow"
        Action   = ["s3:ListBucket"]
        Resource = local.data_bucket_arn
      },
      {
        Sid      = "ReadDataObjects"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:GetObjectVersion"]
        Resource = "${local.data_bucket_arn}/*"
      }
    ]
  })
}

resource "aws_iam_instance_profile" "app" {
  name = "${local.name_prefix}-app-profile"
  role = aws_iam_role.app.name
}

# ---------------------------------------------------------------------------
# VPC flow logs role: may only write to its own log group.
# ---------------------------------------------------------------------------
resource "aws_iam_role" "flow_logs" {
  name        = "${local.name_prefix}-flow-logs-role"
  description = "Role used by VPC Flow Logs to publish to CloudWatch Logs"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "vpc-flow-logs.amazonaws.com" }
        Action    = "sts:AssumeRole"
        Condition = {
          StringEquals = { "aws:SourceAccount" = local.account_id }
        }
      }
    ]
  })
}

resource "aws_iam_role_policy" "flow_logs_publish" {
  name = "publish-flow-logs"
  role = aws_iam_role.flow_logs.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "WriteFlowLogs"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"]
        Resource = ["${local.flow_log_arn}:*"]
      }
    ]
  })
}
