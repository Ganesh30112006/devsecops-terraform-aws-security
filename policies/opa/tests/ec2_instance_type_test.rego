package terraform.ec2_instance_type_test

import data.terraform.ec2_instance_type as policy
import data.tests.helpers as h
import rego.v1

# --- positive cases ----------------------------------------------------------
test_approved_instance_type_passes if {
	r := h.rc("aws_instance", "app", {"instance_type": "t3.micro"})
	count(policy.deny) == 0 with input as h.plan([r], [])
}

test_launch_template_with_approved_type_passes if {
	r := h.rc("aws_launch_template", "lt", {"instance_type": "t3.small"})
	count(policy.deny) == 0 with input as h.plan([r], [])
}

# --- negative cases ----------------------------------------------------------
test_unapproved_instance_type_is_denied if {
	r := h.rc("aws_instance", "big", {"instance_type": "p4d.24xlarge"})
	result := policy.deny with input as h.plan([r], [])
	some f in result
	f.policy_id == "POL-006"
	contains(f.msg, "p4d.24xlarge")
}

test_unapproved_launch_template_type_is_denied if {
	r := h.rc("aws_launch_template", "lt", {"instance_type": "c5.9xlarge"})
	count(policy.deny) == 1 with input as h.plan([r], [])
}
