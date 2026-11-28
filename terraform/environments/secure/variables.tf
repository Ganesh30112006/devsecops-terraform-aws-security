variable "aws_region" {
  description = "AWS region to deploy into. Must be in the approved region list enforced by OPA policy POL-004."
  type        = string
  default     = "ap-south-1"
}

variable "project" {
  description = "Project name, used for resource names and the Project tag."
  type        = string
  default     = "devsecops-capstone"
}

variable "environment" {
  description = "Deployment environment name (dev, test, prod)."
  type        = string
  default     = "dev"
}

variable "owner" {
  description = "Team or person responsible for the resources (Owner tag)."
  type        = string
  default     = "cse-capstone-team"
}

variable "cost_center" {
  description = "Cost center for billing (CostCenter tag)."
  type        = string
  default     = "CSE-CAPSTONE-1"
}

variable "vpc_cidr" {
  description = "CIDR block of the VPC."
  type        = string
  default     = "10.20.0.0/16"
}

variable "private_subnet_cidr" {
  description = "CIDR block of the private application subnet."
  type        = string
  default     = "10.20.1.0/24"
}

variable "admin_cidr" {
  description = "Internal CIDR allowed to reach the instance over SSH. Never 0.0.0.0/0 (blocked by POL-003)."
  type        = string
  default     = "10.20.0.0/24"
}

variable "instance_type" {
  description = "EC2 instance type. Must be in the approved list enforced by POL-006."
  type        = string
  default     = "t3.micro"
}

variable "ami_id" {
  description = "Optional AMI ID. When null, the latest Amazon Linux 2023 AMI is looked up."
  type        = string
  default     = null
}

variable "log_retention_days" {
  description = "Retention for VPC flow logs in CloudWatch Logs."
  type        = number
  default     = 365
}

variable "offline_plan" {
  description = "Build the plan without contacting AWS (security scanning only; such a plan is never applied)."
  type        = bool
  default     = false
}
