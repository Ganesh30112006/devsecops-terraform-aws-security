# Simulates a developer weakening the SECURE stack in a pull request:
#   python -m devsecops scan --env secure --offline --var-file examples/insecure-change.tfvars
# Expected result: the security gate REJECTS the change (POL-003, POL-004, POL-006 and Checkov CKV_AWS_24).
admin_cidr    = "0.0.0.0/0"  # SSH open to the internet
instance_type = "c5.4xlarge" # not an approved instance type
aws_region    = "eu-west-3"  # not an approved region
