# Builders for small mock Terraform plans used by the policy unit tests.
package tests.helpers

import rego.v1

rc(type, name, after) := {
	"address": sprintf("%s.%s", [type, name]),
	"mode": "managed",
	"type": type,
	"name": name,
	"change": {"actions": ["create"], "after": after, "after_unknown": {}},
}

# Configuration entry whose `attr` references another resource.
cfg_ref(type, name, attr, target) := {
	"address": sprintf("%s.%s", [type, name]),
	"type": type,
	"name": name,
	"expressions": {attr: {"references": [sprintf("%s.id", [target]), target]}},
}

plan(changes, cfg_resources) := {
	"variables": {"aws_region": {"value": "ap-south-1"}},
	"resource_changes": changes,
	"configuration": {
		"provider_config": {"aws": {"name": "aws", "expressions": {"region": {"references": ["var.aws_region"]}}}},
		"root_module": {"resources": cfg_resources},
	},
}

good_tags := {
	"Project": "capstone", "Environment": "dev", "Owner": "team",
	"CostCenter": "CC-1", "ManagedBy": "Terraform",
}

# Collects the policy IDs of a set of Conftest findings.
ids(findings) := {f.policy_id | some f in findings}
