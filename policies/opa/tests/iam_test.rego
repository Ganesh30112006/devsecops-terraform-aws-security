package terraform.iam_test

import data.terraform.iam as policy
import data.tests.helpers as h
import rego.v1

doc(statements) := json.marshal({"Version": "2012-10-17", "Statement": statements})

trust(principal) := doc([{"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}])

# --- positive cases ----------------------------------------------------------
test_scoped_policy_passes if {
	r := h.rc("aws_iam_role_policy", "read", {"policy": doc([{
		"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::my-data/*",
	}])})
	count(policy.deny) == 0 with input as h.plan([r], [])
}

test_service_wildcard_on_specific_resource_passes if {
	r := h.rc("aws_iam_policy", "p", {"policy": doc([{
		"Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::my-data",
	}])})
	count(policy.deny) == 0 with input as h.plan([r], [])
}

test_service_trust_policy_passes if {
	r := h.rc("aws_iam_role", "app", {"assume_role_policy": trust({"Service": "ec2.amazonaws.com"})})
	count(policy.deny) == 0 with input as h.plan([r], [])
}

test_read_only_managed_policy_passes if {
	r := h.rc("aws_iam_role_policy_attachment", "ro", {"policy_arn": "arn:aws:iam::aws:policy/ReadOnlyAccess"})
	count(policy.deny) == 0 with input as h.plan([r], [])
}

# --- negative cases ----------------------------------------------------------
test_full_wildcard_is_denied if {
	r := h.rc("aws_iam_policy", "admin", {"policy": doc([{"Effect": "Allow", "Action": "*", "Resource": "*"}])})
	result := policy.deny with input as h.plan([r], [])
	some f in result
	f.policy_id == "POL-007"
	contains(f.msg, "Action \"*\"")
}

test_service_wildcard_on_all_resources_is_denied if {
	r := h.rc("aws_iam_user_policy", "u", {"policy": doc([{"Effect": "Allow", "Action": ["iam:*"], "Resource": ["*"]}])})
	count(policy.deny) == 1 with input as h.plan([r], [])
}

test_allow_not_action_is_denied if {
	r := h.rc("aws_iam_group_policy", "g", {"policy": doc([{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}])})
	count(policy.deny) == 1 with input as h.plan([r], [])
}

test_administrator_access_attachment_is_denied if {
	r := h.rc("aws_iam_role_policy_attachment", "admin", {"policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"})
	count(policy.deny) == 1 with input as h.plan([r], [])
}

test_open_trust_policy_is_denied if {
	r := h.rc("aws_iam_role", "ci", {"assume_role_policy": trust({"AWS": "*"})})
	count(policy.deny) == 1 with input as h.plan([r], [])
}

test_inline_role_policy_is_checked if {
	r := h.rc("aws_iam_role", "r", {
		"assume_role_policy": trust({"Service": "ec2.amazonaws.com"}),
		"inline_policy": [{"name": "x", "policy": doc([{"Effect": "Allow", "Action": "*", "Resource": "*"}])}],
	})
	count(policy.deny) == 1 with input as h.plan([r], [])
}
