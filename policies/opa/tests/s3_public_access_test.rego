package terraform.s3_public_access_test

import data.terraform.s3_public_access as policy
import data.tests.helpers as h
import rego.v1

bucket := h.rc("aws_s3_bucket", "data", {"bucket": "my-data"})

full_pab := h.rc("aws_s3_bucket_public_access_block", "data", {
	"block_public_acls": true, "block_public_policy": true,
	"ignore_public_acls": true, "restrict_public_buckets": true,
})

pab_cfg := h.cfg_ref("aws_s3_bucket_public_access_block", "data", "bucket", "aws_s3_bucket.data")

# --- positive cases ----------------------------------------------------------
test_private_bucket_with_full_public_access_block_passes if {
	count(policy.deny) == 0 with input as h.plan([bucket, full_pab], [pab_cfg])
}

test_deny_statement_with_wildcard_principal_is_allowed if {
	pol := h.rc("aws_s3_bucket_policy", "data", {"policy": json.marshal({"Statement": [{
		"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": "*",
		"Condition": {"Bool": {"aws:SecureTransport": "false"}},
	}]})})
	count(policy.deny) == 0 with input as h.plan([bucket, full_pab, pol], [pab_cfg])
}

test_private_acl_passes if {
	acl := h.rc("aws_s3_bucket_acl", "data", {"acl": "private"})
	count(policy.deny) == 0 with input as h.plan([bucket, full_pab, acl], [pab_cfg])
}

# --- negative cases ----------------------------------------------------------
test_bucket_without_public_access_block_is_denied if {
	result := policy.deny with input as h.plan([bucket], [])
	count(result) == 1
	some f in result
	f.policy_id == "POL-001"
	f.resource == "aws_s3_bucket.data"
}

test_partial_public_access_block_is_denied if {
	weak := h.rc("aws_s3_bucket_public_access_block", "data", {
		"block_public_acls": true, "block_public_policy": false,
		"ignore_public_acls": true, "restrict_public_buckets": true,
	})
	result := policy.deny with input as h.plan([bucket, weak], [pab_cfg])
	some f in result
	contains(f.msg, "block_public_policy")
}

test_public_read_acl_is_denied if {
	acl := h.rc("aws_s3_bucket_acl", "data", {"acl": "public-read"})
	result := policy.deny with input as h.plan([bucket, full_pab, acl], [pab_cfg])
	some f in result
	f.resource == "aws_s3_bucket_acl.data"
}

test_anonymous_allow_bucket_policy_is_denied if {
	pol := h.rc("aws_s3_bucket_policy", "data", {"policy": json.marshal({"Statement": [{
		"Sid": "Public", "Effect": "Allow", "Principal": {"AWS": "*"},
		"Action": "s3:GetObject", "Resource": "arn:aws:s3:::my-data/*",
	}]})})
	result := policy.deny with input as h.plan([bucket, full_pab, pol], [pab_cfg])
	some f in result
	f.resource == "aws_s3_bucket_policy.data"
}
