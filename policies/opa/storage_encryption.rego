# POL-002 - Enforce encryption at rest for storage resources.
package terraform.storage_encryption

import data.lib.terraform as tf
import rego.v1

# S3: an explicit server-side encryption configuration must exist.
deny contains v if {
	some bucket in tf.resources_of_type("aws_s3_bucket")
	not has_sse_configuration(bucket)
	v := tf.finding("POL-002", bucket.address, sprintf(
		"S3 bucket '%s' has no aws_s3_bucket_server_side_encryption_configuration",
		[tf.label(bucket)],
	))
}

has_sse_configuration(bucket) if {
	some sse in tf.resources_of_type("aws_s3_bucket_server_side_encryption_configuration")
	tf.refers_to(sse, "bucket", bucket)
}

# S3: the algorithm must be on the approved list.
deny contains v if {
	some sse in tf.resources_of_type("aws_s3_bucket_server_side_encryption_configuration")
	some rule in sse.change.after.rule
	some sse_default in rule.apply_server_side_encryption_by_default
	not sse_default.sse_algorithm in tf.settings.allowed_sse_algorithms
	v := tf.finding("POL-002", sse.address, sprintf(
		"sse_algorithm '%v' is not one of the approved algorithms %v",
		[sse_default.sse_algorithm, tf.settings.allowed_sse_algorithms],
	))
}

# EBS volumes.
deny contains v if {
	some vol in tf.resources_of_type("aws_ebs_volume")
	vol.change.after.encrypted != true
	v := tf.finding("POL-002", vol.address, "EBS volume is not encrypted (encrypted must be true)")
}

# EC2 root and additional EBS block devices.
deny contains v if {
	some inst in tf.resources_of_type("aws_instance")
	some dev in object.get(inst.change.after, "root_block_device", [])
	dev.encrypted != true
	v := tf.finding("POL-002", inst.address, "root_block_device is not encrypted (encrypted must be true)")
}

deny contains v if {
	some inst in tf.resources_of_type("aws_instance")
	some dev in object.get(inst.change.after, "ebs_block_device", [])
	dev.encrypted != true
	v := tf.finding("POL-002", inst.address, sprintf("ebs_block_device %v is not encrypted", [dev.device_name]))
}

# Databases and file systems, if present.
deny contains v if {
	some t in ["aws_db_instance", "aws_rds_cluster"]
	some db in tf.resources_of_type(t)
	db.change.after.storage_encrypted != true
	v := tf.finding("POL-002", db.address, "database storage is not encrypted (storage_encrypted must be true)")
}

deny contains v if {
	some efs in tf.resources_of_type("aws_efs_file_system")
	efs.change.after.encrypted != true
	v := tf.finding("POL-002", efs.address, "EFS file system is not encrypted (encrypted must be true)")
}
