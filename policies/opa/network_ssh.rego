# POL-003 - Block SSH / RDP from the public internet.
package terraform.network_ssh

import data.lib.terraform as tf
import rego.v1

# Inline ingress blocks on aws_security_group.
deny contains v if {
	some sg in tf.resources_of_type("aws_security_group")
	some rule in object.get(sg.change.after, "ingress", [])
	some port in tf.settings.restricted_admin_ports
	covers_port(rule.protocol, rule.from_port, rule.to_port, port)
	some cidr in public_sources(object.get(rule, "cidr_blocks", []), object.get(rule, "ipv6_cidr_blocks", []))
	v := tf.finding("POL-003", sg.address, sprintf(
		"inline ingress rule allows port %d from %s (protocol %v, ports %v-%v)",
		[port, cidr, rule.protocol, rule.from_port, rule.to_port],
	))
}

# Standalone aws_security_group_rule resources.
deny contains v if {
	some rule in tf.resources_of_type("aws_security_group_rule")
	a := rule.change.after
	a.type == "ingress"
	some port in tf.settings.restricted_admin_ports
	covers_port(a.protocol, a.from_port, a.to_port, port)
	some cidr in public_sources(object.get(a, "cidr_blocks", []), object.get(a, "ipv6_cidr_blocks", []))
	v := tf.finding("POL-003", rule.address, sprintf(
		"ingress rule allows port %d from %s (protocol %v, ports %v-%v)",
		[port, cidr, a.protocol, a.from_port, a.to_port],
	))
}

# aws_vpc_security_group_ingress_rule resources (one CIDR per rule).
deny contains v if {
	some rule in tf.resources_of_type("aws_vpc_security_group_ingress_rule")
	a := rule.change.after
	some port in tf.settings.restricted_admin_ports
	covers_port(a.ip_protocol, a.from_port, a.to_port, port)
	some cidr in public_sources([object.get(a, "cidr_ipv4", null)], [object.get(a, "cidr_ipv6", null)])
	v := tf.finding("POL-003", rule.address, sprintf(
		"ingress rule allows port %d from %s (protocol %v, ports %v-%v)",
		[port, cidr, a.ip_protocol, a.from_port, a.to_port],
	))
}

public_sources(v4, v6) := {c |
	some list in [v4, v6]
	is_array(list)
	some c in list
	c in tf.settings.public_cidrs
}

# Protocol "-1"/"all" opens every port.
covers_port(protocol, _, _, _) if lower(sprintf("%v", [protocol])) in {"-1", "all"}

covers_port(protocol, from, to, port) if {
	lower(sprintf("%v", [protocol])) in {"tcp", "6"}
	from <= port
	to >= port
}
