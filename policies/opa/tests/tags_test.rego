package terraform.tags_test

import data.terraform.tags as policy
import data.tests.helpers as h
import rego.v1

# --- positive cases ----------------------------------------------------------
test_all_tags_via_tags_all_pass if {
	r := h.rc("aws_vpc", "main", {"tags": null, "tags_all": h.good_tags})
	count(policy.deny) == 0 with input as h.plan([r], [])
}

test_untaggable_resource_is_ignored if {
	r := h.rc("aws_iam_role_policy", "p", {"policy": "{}"})
	count(policy.deny) == 0 with input as h.plan([r], [])
}

# --- negative cases ----------------------------------------------------------
test_missing_tags_are_denied if {
	r := h.rc("aws_instance", "web", {"tags": {"Name": "web"}, "tags_all": {"Name": "web"}})
	result := policy.deny with input as h.plan([r], [])
	some f in result
	f.policy_id == "POL-005"
	contains(f.msg, "CostCenter")
}

test_empty_tag_value_is_denied if {
	tags := object.union(h.good_tags, {"Owner": "  "})
	r := h.rc("aws_s3_bucket", "b", {"tags": tags, "tags_all": tags})
	result := policy.deny with input as h.plan([r], [])
	some f in result
	contains(f.msg, "Owner")
}

test_null_tags_are_denied if {
	r := h.rc("aws_subnet", "s", {"tags": null, "tags_all": null})
	count(policy.deny) == 1 with input as h.plan([r], [])
}
