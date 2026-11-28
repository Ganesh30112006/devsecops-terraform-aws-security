# POL-008 - Protect critical resources from deletion or replacement.
package terraform.destructive_changes

import data.lib.terraform as tf
import rego.v1

deny contains v if {
	some rc in input.resource_changes
	rc.mode == "managed"
	rc.type in tf.settings.protected_resource_types
	"delete" in rc.change.actions
	kind := action_label(rc.change.actions)
	v := tf.finding("POL-008", rc.address, sprintf(
		"plan would %s this %s; protected resources hold data or key material and must not be destroyed by a routine deployment",
		[kind, rc.type],
	))
}

action_label(actions) := "replace (destroy and re-create)" if {
	"create" in actions
} else := "delete"
