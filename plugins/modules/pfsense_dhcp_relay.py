#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, the pfsensible.core contributors
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: pfsense_dhcp_relay
short_description: Manage DHCP relay settings
version_added: "0.8.0"
description:
  - Configure Services > DHCP Relay or Services > DHCPv6 Relay.
  - Omitted settings keep their current values.
options:
  ipprotocol:
    description: Address family of the relay.
    type: str
    choices: [inet, inet6]
    default: inet
  enable:
    description:
      - Enable or disable the relay for the selected address family.
      - An enabled relay requires at least one downstream interface and one upstream server.
      - Disable the DHCP server for this address family on all enabled interfaces before enabling the relay.
    type: bool
  interface:
    description:
      - List of downstream interfaces to listen on, specified by pfSense interface ID or description.
      - Each interface needs an address for the selected family when the relay runs.
      - Use an empty list to clear the interfaces while the relay is disabled.
    type: list
    elements: str
  server:
    description:
      - List of upstream DHCP server IP addresses for the selected address family.
      - Use an empty list to clear the servers while the relay is disabled.
    type: list
    elements: str
  agentoption:
    description:
      - Append circuit ID and agent ID to relayed DHCPv4 requests.
      - For DHCPv6, this sets the checkbox in the pfSense configuration. The DHCPv6 daemon uses its built-in handling of relay agent information.
    type: bool
  carpstatusvip:
    description:
      - Address or description of a CARP virtual IP in the selected family.
      - The relay follows the CARP status of this VIP. Set to V(none) to remove this dependency.
    type: str
author: pfsensible contributors (@pfsensible)
"""

EXAMPLES = r"""
- name: Forward DHCP requests from the guest and lab networks
  pfsensible.core.pfsense_dhcp_relay:
    enable: true
    interface: [Guest, Lab]
    server: [192.0.2.10, 192.0.2.11]
    agentoption: true

- name: Enable DHCPv6 relay on the guest network
  pfsensible.core.pfsense_dhcp_relay:
    ipprotocol: inet6
    enable: true
    interface: [Guest]
    server: ["2001:db8::10"]

- name: Disable DHCPv4 relay and retain its settings
  pfsensible.core.pfsense_dhcp_relay:
    enable: false
"""

RETURN = r"""
commands:
  description: Pseudo-CLI commands describing configuration changes.
  returned: always
  type: list
  elements: str
  sample: ["update dhcp_relay inet set enable=False"]
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.core.plugins.module_utils.module_config_base import PFSenseModuleConfigBase

DHCP_RELAY_ARGUMENT_SPEC = dict(
    ipprotocol=dict(type="str", choices=["inet", "inet6"], default="inet"),
    enable=dict(type="bool"),
    interface=dict(type="list", elements="str"),
    server=dict(type="list", elements="str"),
    agentoption=dict(type="bool"),
    carpstatusvip=dict(type="str"),
)


class PFSenseDHCPRelayModule(PFSenseModuleConfigBase):
    """Manage DHCPv4 and DHCPv6 relay configuration."""

    @staticmethod
    def get_argument_spec():
        return DHCP_RELAY_ARGUMENT_SPEC

    def __init__(self, module, pfsense=None):
        self.family = module.params["ipprotocol"]
        self.ipv6 = self.family == "inet6"
        node = "dhcrelay6" if self.ipv6 else "dhcrelay"
        update_php = f'require_once("services.inc");\nservices_{node}_configure();'
        if not self.ipv6:
            update_php = 'require_once("filter.inc");\n' + update_php + "\nfilter_configure();"
        super(PFSenseDHCPRelayModule, self).__init__(
            module,
            pfsense,
            name="pfsense_dhcp_relay",
            root="pfsense",
            node=node,
            update_php=update_php,
            arg_route=dict(
                interface=dict(parse=PFSenseDHCPRelayModule._parse_interfaces, remove_if=[]),
                server=dict(parse=PFSenseDHCPRelayModule._parse_servers, remove_if=[]),
                carpstatusvip=dict(parse=PFSenseDHCPRelayModule._parse_carp_vip),
            ),
            bool_style="absent/present",
        )
        self.non_xml_params = ("ipprotocol",)

    def _parse_interfaces(self, param, params, obj):
        interfaces = []
        for name in params[param]:
            interface = self.pfsense.parse_interface(name, with_virtual=False)
            if not self.pfsense.is_interface_port(interface):
                self.module.fail_json(msg=f"{name!r} must identify an assigned interface.")
            interfaces.append(interface)
        obj[param] = ",".join(dict.fromkeys(interfaces))

    def _parse_servers(self, param, params, obj):
        servers = params[param]
        is_address = self.pfsense.is_ipv6_address if self.ipv6 else self.pfsense.is_ipv4_address
        for server in servers:
            if "%" in server or not is_address(server):
                family = "IPv6" if self.ipv6 else "IPv4"
                self.module.fail_json(msg=f"{server!r} must be a valid {family} address for an upstream DHCP server.")
        obj[param] = ",".join(dict.fromkeys(servers))

    def _parse_carp_vip(self, param, params, obj):
        value = params[param]
        if value == "none":
            obj[param] = value
            return
        vip = self.pfsense.find_virtual_ip(value, modes=("carp",))
        is_address = self.pfsense.is_ipv6_address if self.ipv6 else self.pfsense.is_ipv4_address
        if vip is None or not vip.findtext("uniqid") or not is_address(vip.findtext("subnet")):
            self.module.fail_json(msg=f"{value!r} must identify a CARP virtual IP for {self.family}.")
        obj[param] = "_vip" + vip.findtext("uniqid")

    def _params_to_obj(self):
        obj = super(PFSenseDHCPRelayModule, self)._params_to_obj()
        if "enable" in obj:
            if not obj.get("interface") or not obj.get("server"):
                self.module.fail_json(msg="An enabled DHCP relay requires at least one downstream interface and one upstream server.")
            server_node = "dhcpdv6" if self.ipv6 else "dhcpd"
            for interface in self.pfsense.get_elements("interfaces/*"):
                if interface.find("enable") is not None and self.root_elt.find(f"{server_node}/{interface.tag}/enable") is not None:
                    self.module.fail_json(msg=f"Disable the {self.family} DHCP server on {interface.tag!r} before enabling the relay.")
        return obj

    def _get_obj_name(self):
        return self.family

    def run(self, params):
        if any(value is not None for key, value in params.items() if key != "ipprotocol"):
            super(PFSenseDHCPRelayModule, self).run(params)


def main():
    module = AnsibleModule(argument_spec=DHCP_RELAY_ARGUMENT_SPEC, supports_check_mode=True)
    pfmodule = PFSenseDHCPRelayModule(module)
    pfmodule.run(module.params)
    pfmodule.commit_changes()


if __name__ == "__main__":
    main()
