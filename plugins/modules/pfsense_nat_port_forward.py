#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2019, Frederic Bor <frederic.bor@wanadoo.fr>
# Copyright: (c) 2023, Orion Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

ANSIBLE_METADATA = {"metadata_version": "1.1", "status": ["preview"], "supported_by": "community"}

DOCUMENTATION = """
---
module: pfsense_nat_port_forward
version_added: 0.1.0
author: Frederic Bor (@f-bor)
short_description: Manage pfSense port forwarding NAT (DNAT) rules
description:
  - Manage pfSense port forwarding NAT (DNAT) rules.
notes:
options:
  descr:
    description: The name of the NAT rule
    required: true
    default: null
    type: str
  disabled:
    description: Is the rule disabled
    default: false
    type: bool
  nordr:
    description: Disable redirection for traffic matching this rule
    default: false
    type: bool
  interface:
    description: The interface for the rule
    required: false
    type: str
  ipprotocol:
    description: The IP protocol
    default: inet
    choices: [ "inet", "inet6" ]
    type: str
  protocol:
    description: Which protocol this rule should match.
    default: tcp
    choices: [ "tcp", "udp", "tcp/udp", "icmp", "esp", "ah", "gre", "ipv6", "igmp", "pim", "ospf" ]
    type: str
  source:
    description:
      - The source address, in [!]{IP,HOST,ALIAS,any,IP:INTERFACE,NET:INTERFACE}[:port] format.
      - You can use a virtual IP description in place of its address.
    default: null
    type: str
  source_port:
    description:
      - Source port to match. Accepts a port number, a port alias, or an inclusive range in C(first-last) format.
      - Overrides any port supplied with O(source). Use with C(tcp), C(udp), or C(tcp/udp).
    type: str
    version_added: 0.8.0
  destination:
    description:
      - The destination address, in [!]{IP,HOST,ALIAS,any,IP:INTERFACE,NET:INTERFACE}[:port] format.
      - You can use a virtual IP description in place of its address.
    default: null
    type: str
  destination_port:
    description:
      - Incoming destination port to match. Accepts a port number, a port alias, or an inclusive range in C(first-last) format.
      - Overrides any port supplied with O(destination). Use with C(tcp), C(udp), or C(tcp/udp).
      - Set the translated port using O(target).
    type: str
    version_added: 0.8.0
  target:
    description:
      - The redirect target address, host alias, or interface address.
      - You can use a virtual IP description in place of its address.
      - For an interface address, use its display name (C(IoT)), the explicit form C(IP:IoT), or the pfSense interface address token (C(opt4ip)).
      - Append a colon and a port number or port alias for C(tcp), C(udp), and C(tcp/udp).
      - Enclose a literal IPv6 target in brackets when appending a port, for example C([2001:db8::10]:8443).
      - For a numeric incoming port range, specify the first translated port or an inclusive C(first-last) range of the same size.
      - The incoming ports can be set with C(destination_port) or in the destination address.
    required: false
    default: null
    type: str
  natreflection:
    description: Allows NAT reflection to be enabled or disabled on a per-port forward basis.
    default: system-default
    choices: [ "system-default", "enable", "purenat", "disable" ]
    type: str
  associated_rule:
    description: >
      Choose one of Add an associated filter rule gets updated when the port forward is updated,
      or Add an unassociated filter rule, or pass which passes all traffic that matches the entry without having a firewall rule at all.
    default: associated
    choices: [ "associated", "unassociated", "pass", "none" ]
    type: str
  nosync:
    description: Prevents the rule on Master from automatically syncing to other CARP members. This does NOT prevent the rule from being overwritten on Slave.
    default: false
    type: bool
  state:
    description: State in which to leave the rule
    default: present
    choices: [ "present", "absent" ]
    type: str
  after:
    description: Rule to go after, or "top"
    type: str
  before:
    description: Rule to go before, or "bottom"
    type: str
"""

EXAMPLES = """
- name: "Add NAT port forward traffic rule"
  pfsense_nat_port_forward:
    descr: 'ssh'
    interface: wan
    source: any
    destination: any
    destination_port: "2222"
    target: 1.2.3.4:22
    associated_rule: pass
    state: present
- name: Redirect DNS to the firewall's IoT interface address
  pfsensible.core.pfsense_nat_port_forward:
    descr: Redirect IoT DNS
    interface: IoT
    protocol: tcp/udp
    source: any
    destination: "!IoT"
    destination_port: "53"
    target: "IoT:53"
    associated_rule: pass
- name: "Delete NAT port forward traffic rule"
  pfsense_nat_port_forward:
    descr: 'ssh'
    state: absent
"""

RETURN = """
commands:
    description: the set of commands that would be pushed to the remote device (if pfSense had a CLI)
    returned: always
    type: list
    sample: [
        "create nat_port_forward 'ssh', interface='wan', source='any', destination='any', destination_port='2222', target='1.2.3.4:22', associated_rule='pass'",
        "delete nat_port_forward 'ssh'"
    ]
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.core.plugins.module_utils.nat_port_forward import (
    PFSenseNatPortForwardModule,
    NAT_PORT_FORWARD_ARGUMENT_SPEC,
    NAT_PORT_FORWARD_REQUIRED_IF,
)


def main():
    module = AnsibleModule(argument_spec=NAT_PORT_FORWARD_ARGUMENT_SPEC, required_if=NAT_PORT_FORWARD_REQUIRED_IF, supports_check_mode=True)

    pfmodule = PFSenseNatPortForwardModule(module)
    pfmodule.run(module.params)
    pfmodule.commit_changes()


if __name__ == "__main__":
    main()
