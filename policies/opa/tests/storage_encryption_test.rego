package terraform.storage_encryption_test

import data.terraform.storage_encryption as policy
import data.tests.helpers as h
import rego.v1

bucket := h.rc("aws_s3_bucket", "data", {"bucket": "my-data"})

sse(algorithm) := h.rc("aws_s3_bucket_server_side_encryption_configuration", "data", {"rule": [{
	"apply_server_side_encryption_by_default": [{"sse_algorithm": algorithm}],
}]})

sse_cfg := h.cfg_ref("aws_s3_bucket_server_side_encryption_configuration", "data", "bucket", "aws_s3_bucket.data")

# --- positive cases ----------------------------------------------------------
test_kms_encrypted_bucket_passes if {
	count(policy.deny) == 0 with input as h.plan([bucket, sse("aws:kms")], [sse_cfg])
}

test_sse_s3_encrypted_bucket_passes if {
	count(policy.deny) == 0 with input as h.plan([bucket, sse("AES256")], [sse_cfg])
}

test_encrypted_ebs_and_root_volume_pass if {
	vol := h.rc("aws_ebs_volume", "v", {"encrypted": true})
	inst := h.rc("aws_instance", "i", {"root_block_device": [{"encrypted": true}], "ebs_block_device": []})
	count(policy.deny) == 0 with input as h.plan([vol, inst], [])
}

# --- negative cases ----------------------------------------------------------
test_bucket_without_encryption_is_denied if {
	result := policy.deny with input as h.plan([bucket], [])
	some f in result
	f.policy_id == "POL-002"
	f.resource == "aws_s3_bucket.data"
}

test_unapproved_algorithm_is_denied if {
	result := policy.deny with input as h.plan([bucket, sse("none")], [sse_cfg])
	count(result) == 1
}

test_unencrypted_ebs_volume_is_denied if {
	vol := h.rc("aws_ebs_volume", "v", {"encrypted": false})
	result := policy.deny with input as h.plan([vol], [])
	some f in result
	f.resource == "aws_ebs_volume.v"
}

test_unencrypted_root_volume_is_denied if {
	inst := h.rc("aws_instance", "i", {"root_block_device": [{"encrypted": false}]})
	result := policy.deny with input as h.plan([inst], [])
	some f in result
	contains(f.msg, "root_block_device")
}

test_unencrypted_rds_is_denied if {
	db := h.rc("aws_db_instance", "db", {"storage_encrypted": false})
	count(policy.deny) == 1 with input as h.plan([db], [])
}
