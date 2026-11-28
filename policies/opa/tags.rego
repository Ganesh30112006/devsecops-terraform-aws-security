# POL-005 - Mandatory resource tags.
package terraform.tags

import data.lib.terraform as tf
import rego.v1

# A resource is taggable when its schema has tags_all (or tags).
taggable(rc) if "tags_all" in object.keys(rc.change.after)

taggable(rc) if "tags" in object.keys(rc.change.after)

# Effective tags: tags_all (includes provider default_tags) when known,
# otherwise the resource's own tags.
effective_tags(rc) := rc.change.after.tags_all if is_object(rc.change.after.tags_all)

else := rc.change.after.tags if is_object(rc.change.after.tags)

else := {}

deny contains v if {
	some rc in tf.resources
	taggable(rc)
	tags := effective_tags(rc)
	missing := [t |
		some t in tf.settings.mandatory_tags
		not non_empty(tags, t)
	]
	count(missing) > 0
	v := tf.finding("POL-005", rc.address, sprintf("missing mandatory tags: %s", [concat(", ", missing)]))
}

non_empty(tags, key) if {
	is_string(tags[key])
	trim_space(tags[key]) != ""
}
