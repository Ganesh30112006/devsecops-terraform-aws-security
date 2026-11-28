package terraform.region_test

import data.terraform.region as policy
import data.tests.helpers as h
import rego.v1

vpc(region) := h.rc("aws_vpc", "main", {"region": region})

with_region(p, region) := object.union(p, {"variables": {"aws_region": {"value": region}}})

# --- positive cases ----------------------------------------------------------
test_approved_region_passes if {
	count(policy.deny) == 0 with input as h.plan([vpc("ap-south-1")], [])
}

test_second_approved_region_passes if {
	count(policy.deny) == 0 with input as with_region(h.plan([vpc("us-east-1")], []), "us-east-1")
}

test_region_list_is_configurable if {
	count(policy.deny) == 0 with input as with_region(h.plan([vpc("eu-west-1")], []), "eu-west-1")
		with data.policy_config.settings.approved_regions as ["eu-west-1"]
}

test_constant_provider_region_is_read if {
	p := json.patch(h.plan([], []), [{
		"op": "replace", "path": "/configuration/provider_config/aws/expressions/region",
		"value": {"constant_value": "ap-south-1"},
	}])
	count(policy.deny) == 0 with input as p
}

# --- negative cases ----------------------------------------------------------
test_unapproved_provider_region_is_denied if {
	result := policy.deny with input as with_region(h.plan([], []), "eu-west-3")
	some f in result
	f.policy_id == "POL-004"
	f.resource == "provider.aws"
}

test_unapproved_resource_region_is_denied if {
	result := policy.deny with input as h.plan([vpc("sa-east-1")], [])
	some f in result
	f.resource == "aws_vpc.main"
}

test_unknown_provider_region_fails_closed if {
	p := json.patch(h.plan([], []), [{
		"op": "replace", "path": "/configuration/provider_config/aws/expressions",
		"value": {},
	}])
	result := policy.deny with input as p
	some f in result
	contains(f.msg, "could not be determined")
}
