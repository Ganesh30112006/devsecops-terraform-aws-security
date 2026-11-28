# POL-004 - Only deploy to approved AWS regions.
package terraform.region

import data.lib.terraform as tf
import rego.v1

approved := tf.settings.approved_regions

# Region of each AWS provider configuration (default and aliased).
provider_regions[key] := region if {
	some key, p in input.configuration.provider_config
	p.name == "aws"
	region := resolve(p.expressions.region)
}

resolve(expr) := expr.constant_value if is_string(expr.constant_value)

else := input.variables[name].value if {
	some ref in expr.references
	startswith(ref, "var.")
	name := substring(ref, 4, -1)
	is_string(input.variables[name].value)
}

deny contains v if {
	some key, region in provider_regions
	not region in approved
	v := tf.finding("POL-004", sprintf("provider.%s", [key]), sprintf(
		"provider region '%s' is not approved; approved regions: %v",
		[region, approved],
	))
}

# Fail closed: an AWS provider whose region cannot be determined from the plan.
deny contains v if {
	some key, p in input.configuration.provider_config
	p.name == "aws"
	not provider_regions[key]
	v := tf.finding("POL-004", sprintf("provider.%s", [key]), "provider region could not be determined from the plan; set it explicitly or through a variable")
}

# AWS provider v6+ records the effective region on every regional resource.
deny contains v if {
	some rc in tf.resources
	region := rc.change.after.region
	is_string(region)
	not region in approved
	v := tf.finding("POL-004", rc.address, sprintf(
		"resource region '%s' is not approved; approved regions: %v",
		[region, approved],
	))
}
