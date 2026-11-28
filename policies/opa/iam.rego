# POL-007 - Block overly permissive IAM.
package terraform.iam

import data.lib.terraform as tf
import rego.v1

policy_resource_types := {"aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"}

attachment_types := {"aws_iam_role_policy_attachment", "aws_iam_user_policy_attachment", "aws_iam_group_policy_attachment", "aws_iam_policy_attachment"}

# Every (resource, policy document) pair: standalone and inline role policies.
documents contains [rc.address, doc] if {
	some rc in tf.resources
	rc.type in policy_resource_types
	doc := tf.parse_policy(rc.change.after.policy)
}

documents contains [rc.address, doc] if {
	some rc in tf.resources_of_type("aws_iam_role")
	some inline in object.get(rc.change.after, "inline_policy", [])
	doc := tf.parse_policy(inline.policy)
}

allow_statements contains [addr, stmt] if {
	some [addr, doc] in documents
	some stmt in tf.statements(doc)
	stmt.Effect == "Allow"
}

# Action "*" - full administrator.
deny contains v if {
	some [addr, stmt] in allow_statements
	some action in tf.as_array(object.get(stmt, "Action", []))
	action == "*"
	v := tf.finding("POL-007", addr, "policy allows Action \"*\" (every action in every AWS service)")
}

# Service-wide wildcard such as "s3:*" on Resource "*".
deny contains v if {
	some [addr, stmt] in allow_statements
	some action in tf.as_array(object.get(stmt, "Action", []))
	action != "*"
	endswith(action, ":*")
	"*" in tf.as_array(object.get(stmt, "Resource", []))
	v := tf.finding("POL-007", addr, sprintf("policy allows every '%s' action on Resource \"*\"", [action]))
}

# Allow + NotAction grants everything except a list - effectively admin.
deny contains v if {
	some [addr, stmt] in allow_statements
	stmt.NotAction
	v := tf.finding("POL-007", addr, "policy uses Allow with NotAction, which grants every action not listed")
}

# Administrator-level AWS-managed policies.
deny contains v if {
	some rc in tf.resources
	rc.type in attachment_types
	rc.change.after.policy_arn in tf.settings.forbidden_managed_policy_arns
	v := tf.finding("POL-007", rc.address, sprintf("attaches the administrator-level managed policy %s", [rc.change.after.policy_arn]))
}

deny contains v if {
	some rc in tf.resources_of_type("aws_iam_role")
	some arn in object.get(rc.change.after, "managed_policy_arns", [])
	arn in tf.settings.forbidden_managed_policy_arns
	v := tf.finding("POL-007", rc.address, sprintf("role has the administrator-level managed policy %s", [arn]))
}

# Trust policy that lets any AWS principal assume the role.
deny contains v if {
	some rc in tf.resources_of_type("aws_iam_role")
	doc := tf.parse_policy(rc.change.after.assume_role_policy)
	some stmt in tf.statements(doc)
	stmt.Effect == "Allow"
	tf.is_public_principal(stmt.Principal)
	not stmt.Condition
	v := tf.finding("POL-007", rc.address, "trust policy lets any AWS principal (\"*\") assume this role")
}

# A policy document that is only known after apply cannot be checked now.
warn contains msg if {
	some rc in tf.resources
	rc.type in policy_resource_types
	rc.change.after_unknown.policy == true
	msg := sprintf("[POL-007] %s: policy document is computed at apply time and could not be evaluated; build it from known values", [rc.address])
}
