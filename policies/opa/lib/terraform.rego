# Shared helpers for evaluating `terraform show -json` plan output.
package lib.terraform

import rego.v1

settings := data.policy_config.settings

# Managed resources that will exist after apply (create, update, no-op,
# replace). Pure deletes are ignored: a resource being removed cannot be
# insecure afterwards.
resources contains rc if {
	some rc in input.resource_changes
	rc.mode == "managed"
	rc.change.actions != ["delete"]
	rc.change.after != null
}

resources_of_type(t) := {rc | some rc in resources; rc.type == t}

# Address without count/for_each index, e.g. aws_s3_bucket.data["a"] -> aws_s3_bucket.data
base_address(rc) := concat(".", [prefix, rc.type, rc.name]) if {
	prefix := rc.module_address
} else := concat(".", [rc.type, rc.name])

# Configuration block (from the "configuration" section) of a resource.
config_resource(rc) := cfg if {
	some cfg in input.configuration.root_module.resources
	cfg.address == concat(".", [rc.type, rc.name])
}

# True when `attr` of `rc` references the resource `target`, either through
# a Terraform reference in the configuration (works while the target ID is
# still unknown) or by equal known values in the plan.
refers_to(rc, attr, target) if {
	cfg := config_resource(rc)
	some ref in cfg.expressions[attr].references
	ref_matches(ref, base_address(target))
}

refers_to(rc, attr, target) if {
	value := rc.change.after[attr]
	is_string(value)
	value != ""
	some key in ["bucket", "id", "name"]
	value == object.get(target.change.after, key, null)
}

ref_matches(ref, addr) if ref == addr

ref_matches(ref, addr) if startswith(ref, concat("", [addr, "."]))

ref_matches(ref, addr) if startswith(ref, concat("", [addr, "["]))

# Display name for messages: the bucket/name attribute when known.
label(rc) := rc.change.after.bucket if is_string(rc.change.after.bucket)
else := rc.change.after.name if is_string(rc.change.after.name)
else := rc.address

# Builds a Conftest failure. Extra keys are reported by Conftest under
# "metadata" and consumed by the dashboard/report generator.
finding(policy_id, rc_address, detail) := {
	"msg": sprintf("[%s] %s: %s", [policy_id, rc_address, detail]),
	"policy_id": policy_id,
	"policy_title": data.policy_config.policies[policy_id].title,
	"resource": rc_address,
	"severity": data.policy_config.policies[policy_id].severity,
	"enforcement": data.policy_config.policies[policy_id].enforcement,
	"remediation": data.policy_config.policies[policy_id].remediation,
}

# ---- IAM policy document helpers -----------------------------------------

as_array(x) := x if is_array(x)

else := [x]

statements(doc) := as_array(doc.Statement)

parse_policy(value) := json.unmarshal(value) if is_string(value)

else := value if is_object(value)

is_public_principal(p) if p == "*"

is_public_principal(p) if {
	is_object(p)
	some v in as_array(object.get(p, "AWS", []))
	v == "*"
}
