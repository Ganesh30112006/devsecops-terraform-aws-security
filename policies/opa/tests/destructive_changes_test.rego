package terraform.destructive_changes_test

import data.terraform.destructive_changes as policy
import data.tests.helpers as h
import rego.v1

change(type, name, actions) := {
	"address": sprintf("%s.%s", [type, name]), "mode": "managed", "type": type, "name": name,
	"change": {"actions": actions, "after": null, "after_unknown": {}},
}

# --- positive cases ----------------------------------------------------------
test_creating_and_updating_protected_resources_passes if {
	count(policy.deny) == 0 with input as h.plan([
		change("aws_s3_bucket", "data", ["create"]),
		change("aws_kms_key", "main", ["update"]),
	], [])
}

test_deleting_unprotected_resource_passes if {
	count(policy.deny) == 0 with input as h.plan([change("aws_instance", "old", ["delete"])], [])
}

# --- negative cases ----------------------------------------------------------
test_deleting_bucket_is_denied if {
	result := policy.deny with input as h.plan([change("aws_s3_bucket", "data", ["delete"])], [])
	some f in result
	f.policy_id == "POL-008"
	contains(f.msg, "delete")
}

test_replacing_kms_key_is_denied if {
	result := policy.deny with input as h.plan([change("aws_kms_key", "main", ["delete", "create"])], [])
	some f in result
	contains(f.msg, "replace")
}

test_protected_types_are_configurable if {
	count(policy.deny) == 1 with input as h.plan([change("aws_instance", "old", ["delete"])], [])
		with data.policy_config.settings.protected_resource_types as ["aws_instance"]
}
