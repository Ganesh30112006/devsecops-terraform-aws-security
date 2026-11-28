# POL-006 - Restrict EC2 instance types.
package terraform.ec2_instance_type

import data.lib.terraform as tf
import rego.v1

deny contains v if {
	some t in ["aws_instance", "aws_spot_instance_request", "aws_launch_template"]
	some rc in tf.resources_of_type(t)
	itype := rc.change.after.instance_type
	is_string(itype)
	not itype in tf.settings.approved_instance_types
	v := tf.finding("POL-006", rc.address, sprintf(
		"instance type '%s' is not approved; approved types: %v",
		[itype, tf.settings.approved_instance_types],
	))
}

# An instance must state its type explicitly (launch templates may omit it).
deny contains v if {
	some rc in tf.resources_of_type("aws_instance")
	not is_string(rc.change.after.instance_type)
	not rc.change.after_unknown.instance_type
	count(object.get(rc.change.after, "launch_template", [])) == 0
	v := tf.finding("POL-006", rc.address, "instance_type is not set")
}
