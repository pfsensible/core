#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2020-2022, Orion Poplawski <orion@nwra.com>
# Copyright: (c) 2020, Frederic Bor <frederic.bor@wanadoo.fr>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

ANSIBLE_METADATA = {"metadata_version": "1.1", "status": ["preview"], "supported_by": "community"}

DOCUMENTATION = """
---
module: pfsense_openvpn_override
version_added: 0.5.0
author: Orion Poplawski (@opoplawski)
short_description: Manage pfSense OpenVPN Client Specific Overrides
description:
  - Manage pfSense OpenVPN Client Specific Overrides
notes:
options:
  name:
    description:
      - The name of the override. The X.509 common name for the client certificate, or the username for VPNs utilizing password authentication.
      - This match is case sensitive.
    required: true
    type: str
  state:
    description: State in which to leave the override
    choices: ["present", "absent"]
    default: present
    type: str
  disable:
    description: Disable this override.
    default: false
    type: bool
  descr:
    description: The description of the override.
    default: null
    type: str
  server_list:
    description: A list of OpenVPN servers this applies to.
    type: list
    elements: str
  block:
    description: Block this client connection based on its common name.
    default: false
    type: bool
  tunnel_network:
    description: IPv4 virtual network used for private communications between this server and client hosts expressed using CIDR notation.
    default: null
    type: str
  tunnel_networkv6:
    description: IPv6 virtual network used for private communications between this server and client hosts expressed using CIDR notation.
    default: null
    type: str
  local_network:
    description: IPv4 networks that will be accessible from the remote endpoint.
    default: null
    type: str
  local_networkv6:
    description: IPv6 networks that will be accessible from the remote endpoint.
    default: null
    type: str
  remote_network:
    description: IPv4 networks that will be routed through the tunnel.
    default: null
    type: str
  remote_networkv6:
    description: IPv6 networks that will be routed through the tunnel.
    default: null
    type: str
  gwredir:
    description: Redirect IPv4 gateway.
    default: no
    type: bool
  push_reset:
    description: Prevent this client from receiving any server-defined client settings.
    default: no
    type: bool
  netbios_enable:
    description:
      - Enable NetBIOS over TCP/IP.
      - The web GUI stores the NetBIOS options only while NetBIOS is enabled. When V(true), the NetBIOS options that are not given
        are cleared. When V(false), they are removed.
      - When not set, the NetBIOS settings are left unchanged.
    type: bool
  netbios_ntype:
    description:
      - 'NetBIOS Node Type. Possible options: b-node (broadcasts), p-node (point-to-point name queries to a WINS server),'
      - m-node (broadcast then query name server), and h-node (query name server, then broadcast).
      - V(none) when NetBIOS is enabled and this option is not given. Requires O(netbios_enable=true).
    choices: ['none', 'b-node', 'p-node', 'm-node', 'h-node']
    type: str
  netbios_scope:
    description:
      - NetBIOS Scope ID. Requires O(netbios_enable=true).
    type: str
  wins_server1:
    description:
      - WINS server 1 given to the clients, an IP address. Requires O(netbios_enable=true).
    type: str
    version_added: 0.8.1
  wins_server2:
    description:
      - WINS server 2 given to the clients, an IP address. Requires O(netbios_enable=true).
    type: str
    version_added: 0.8.1
  nbdd_server1:
    description:
      - NetBIOS over TCP/IP Datagram Distribution server 1 given to the clients, an IP address. Requires O(netbios_enable=true).
    type: str
    version_added: 0.8.1
  nbdd_server2:
    description:
      - NetBIOS over TCP/IP Datagram Distribution server 2 given to the clients, an IP address. Requires O(netbios_enable=true).
    type: str
    version_added: 0.8.1
  wins_server_enable:
    description:
      - Compatibility option for the WINS checkbox. Supplying WINS addresses enables them automatically.
      - V(false) removes both WINS addresses. V(true) without addresses keeps existing addresses while NetBIOS is enabled.
    type: bool
  custom_options:
    description: Additional options to add for this client specific override, separated by a semicolon.
    type: str
"""

EXAMPLES = """
- name: Set IP address for user
  pfsense_openvpn_override:
    name: username
    custom_options: ifconfig-push 10.8.0.2 255.255.255.0
    state: present

- name: Remove override for user
  pfsense_opevpn_override:
    name: username
    state: absent
"""

RETURN = """
commands:
    description: The set of commands that would be pushed to the remote device (if pfSense had a CLI).
    returned: always
    type: list
    sample: ["create OpenVPN override 'username'"]
vpnids:
    description: A list of VPN IDs that the override applies to.
    returned: always
    type: list
    sample: [1,2]
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.core.plugins.module_utils.openvpn_override import (
    PFSenseOpenVPNOverrideModule,
    OPENVPN_OVERRIDE_ARGUMENT_SPEC,
    OPENVPN_OVERRIDE_REQUIRED_IF,
)


def main():
    module = AnsibleModule(argument_spec=OPENVPN_OVERRIDE_ARGUMENT_SPEC, required_if=OPENVPN_OVERRIDE_REQUIRED_IF, supports_check_mode=True)

    pfmodule = PFSenseOpenVPNOverrideModule(module)
    pfmodule.run(module.params)
    pfmodule.commit_changes()


if __name__ == "__main__":
    main()
