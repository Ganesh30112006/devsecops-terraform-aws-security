# POL-001 - Block public S3 access.
package terraform.s3_public_access

import data.lib.terraform as tf
import rego.v1

pab_flags := ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"]

# 1. Every bucket needs a Public Access Block.
deny contains v if {
	some bucket in tf.resources_of_type("aws_s3_bucket")
	not has_public_access_block(bucket)
	v := tf.finding("POL-001", bucket.address, sprintf(
		"S3 bucket '%s' has no aws_s3_bucket_public_access_block, so public ACLs and policies are not blocked",
		[tf.label(bucket)],
	))
}

has_public_access_block(bucket) if {
	some pab in tf.resources_of_type("aws_s3_bucket_public_access_block")
	tf.refers_to(pab, "bucket", bucket)
}

# 2. Every Public Access Block must enable all four settings.
deny contains v if {
	some pab in tf.resources_of_type("aws_s3_bucket_public_access_block")
	disabled := [f | some f in pab_flags; pab.change.after[f] != true]
	count(disabled) > 0
	v := tf.finding("POL-001", pab.address, sprintf(
		"public access block leaves these settings disabled: %s",
		[concat(", ", disabled)],
	))
}

deny contains v if {
	some pab in tf.resources_of_type("aws_s3_account_public_access_block")
	disabled := [f | some f in pab_flags; pab.change.after[f] != true]
	count(disabled) > 0
	v := tf.finding("POL-001", pab.address, sprintf(
		"account-level public access block leaves these settings disabled: %s",
		[concat(", ", disabled)],
	))
}

# 3. No public canned ACLs (bucket ACL resource or legacy bucket argument).
deny contains v if {
	some acl in tf.resources_of_type("aws_s3_bucket_acl")
	acl.change.after.acl in tf.settings.public_s3_acls
	v := tf.finding("POL-001", acl.address, sprintf(
		"canned ACL '%s' grants access to everyone",
		[acl.change.after.acl],
	))
}

deny contains v if {
	some bucket in tf.resources_of_type("aws_s3_bucket")
	acl := object.get(bucket.change.after, "acl", null)
	acl in tf.settings.public_s3_acls
	v := tf.finding("POL-001", bucket.address, sprintf("bucket ACL '%s' grants access to everyone", [acl]))
}

# 4. No ACL grants to the AllUsers / AuthenticatedUsers groups.
deny contains v if {
	some acl in tf.resources_of_type("aws_s3_bucket_acl")
	some acp in object.get(acl.change.after, "access_control_policy", [])
	some grant in acp.grant
	some grantee in grant.grantee
	uri := object.get(grantee, "uri", "")
	is_string(uri)
	regex.match(`acs/groups/global/(AllUsers|AuthenticatedUsers)$`, uri)
	v := tf.finding("POL-001", acl.address, sprintf("ACL grants %s to the public group %s", [grant.permission, uri]))
}

# 5. No bucket policy statement that Allows anonymous access without conditions.
deny contains v if {
	some pol in tf.resources_of_type("aws_s3_bucket_policy")
	doc := tf.parse_policy(pol.change.after.policy)
	some stmt in tf.statements(doc)
	stmt.Effect == "Allow"
	tf.is_public_principal(stmt.Principal)
	not stmt.Condition
	v := tf.finding("POL-001", pol.address, sprintf(
		"bucket policy statement '%s' allows Principal \"*\" (anyone on the internet) with no conditions",
		[object.get(stmt, "Sid", "<no Sid>")],
	))
}
