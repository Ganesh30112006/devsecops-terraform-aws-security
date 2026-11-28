output "vpc_id" {
  description = "ID of the application VPC."
  value       = aws_vpc.main.id
}

output "private_subnet_id" {
  description = "ID of the private application subnet."
  value       = aws_subnet.private.id
}

output "instance_id" {
  description = "ID of the application EC2 instance."
  value       = aws_instance.app.id
}

output "app_security_group_id" {
  description = "ID of the application security group."
  value       = aws_security_group.app.id
}

output "data_bucket" {
  description = "Name of the encrypted application data bucket."
  value       = aws_s3_bucket.data.bucket
}

output "logs_bucket" {
  description = "Name of the S3 access-log bucket."
  value       = aws_s3_bucket.logs.bucket
}

output "kms_key_arn" {
  description = "ARN of the customer-managed KMS key."
  value       = aws_kms_key.main.arn
}
