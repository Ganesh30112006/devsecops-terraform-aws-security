package terraform.network_ssh_test

import data.terraform.network_ssh as policy
import data.tests.helpers as h
import rego.v1

sg(ingress) := h.rc("aws_security_group", "sg", {"ingress": ingress})

rule(from, to, protocol, cidrs, v6) := {
	"from_port": from, "to_port": to, "protocol": protocol,
	"cidr_blocks": cidrs, "ipv6_cidr_blocks": v6,
}

# --- positive cases ----------------------------------------------------------
test_ssh_from_internal_cidr_passes if {
	count(policy.deny) == 0 with input as h.plan([sg([rule(22, 22, "tcp", ["10.0.0.0/24"], [])])], [])
}

test_public_https_passes if {
	count(policy.deny) == 0 with input as h.plan([sg([rule(443, 443, "tcp", ["0.0.0.0/0"], [])])], [])
}

test_vpc_ingress_rule_from_internal_cidr_passes if {
	r := h.rc("aws_vpc_security_group_ingress_rule", "ssh", {
		"ip_protocol": "tcp", "from_port": 22, "to_port": 22,
		"cidr_ipv4": "10.20.0.0/24", "cidr_ipv6": null,
	})
	count(policy.deny) == 0 with input as h.plan([r], [])
}

# --- negative cases ----------------------------------------------------------
test_ssh_from_anywhere_is_denied if {
	result := policy.deny with input as h.plan([sg([rule(22, 22, "tcp", ["0.0.0.0/0"], [])])], [])
	some f in result
	f.policy_id == "POL-003"
	contains(f.msg, "port 22")
}

test_ssh_from_ipv6_anywhere_is_denied if {
	count(policy.deny) == 1 with input as h.plan([sg([rule(22, 22, "tcp", [], ["::/0"])])], [])
}

test_all_protocols_from_anywhere_is_denied if {
	result := policy.deny with input as h.plan([sg([rule(0, 0, "-1", ["0.0.0.0/0"], [])])], [])
	count(result) == 2 # both SSH (22) and RDP (3389) are exposed
}

test_port_range_covering_ssh_is_denied if {
	r := h.rc("aws_security_group_rule", "wide", {
		"type": "ingress", "protocol": "tcp", "from_port": 1, "to_port": 1024,
		"cidr_blocks": ["0.0.0.0/0"], "ipv6_cidr_blocks": null,
	})
	count(policy.deny) == 1 with input as h.plan([r], [])
}

test_vpc_ingress_rule_from_anywhere_is_denied if {
	r := h.rc("aws_vpc_security_group_ingress_rule", "ssh", {
		"ip_protocol": "tcp", "from_port": 22, "to_port": 22,
		"cidr_ipv4": "0.0.0.0/0", "cidr_ipv6": null,
	})
	count(policy.deny) == 1 with input as h.plan([r], [])
}
