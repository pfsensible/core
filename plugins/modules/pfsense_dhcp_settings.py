#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Romain Tiennot
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: pfsense_dhcp_settings

short_description: Manage the general settings of the Kea DHCP server

version_added: "0.8.0"

description:
  - Manage the General Settings and the Custom Configuration of Services > DHCP Server > Settings, or of Services > DHCPv6
    Server > Settings with O(ipprotocol=inet6).
  - The High Availability section of the same page is managed by M(pfsensible.core.pfsense_dhcp_ha).
  - Omitted options preserve existing settings.
  - As the Apply button of the page does, the DNS Resolver (or the DNS Forwarder) is reconfigured when O(dnsreg) or
    O(earlydnsreg) changes, which also reconfigures the DHCP servers. Otherwise, only the DHCP server is reconfigured.

notes:
  - The Kea DHCP backend only (System > Advanced > Networking). The web GUI shows this page with Kea only.
  - On an HA pair, the configuration sync of the primary (System > High Availability, DHCP Server settings for DHCPv4,
    DHCPv6 Server settings for DHCPv6) copies these settings to the secondary the next time it runs. The module does not
    start it.

options:
  ipprotocol:
    description: The DHCP server, V(inet) for DHCPv4 or V(inet6) for DHCPv6.
    type: str
    choices: [inet, inet6]
    default: inet
  dnsreg:
    description:
      - Register the leases in the DNS Resolver ("DNS Registration" in the web GUI).
      - This is the policy of the DHCP servers whose O(pfsensible.core.pfsense_dhcp_server#module:dnsregpolicy) is
        V(default).
    type: bool
  earlydnsreg:
    description:
      - Register the static mappings that have a hostname and an IP address in the DNS Resolver before their first lease
        ("Early DNS Registration" in the web GUI).
      - This is the policy of the DHCP servers whose
        O(pfsensible.core.pfsense_dhcp_server#module:earlydnsregpolicy) is V(default).
    type: bool
  custom_kea_config:
    description:
      - JSON object whose keys pfSense merges into the C(Dhcp4) section of the Kea configuration, or C(Dhcp6) with
        O(ipprotocol=inet6) ("Custom Configuration" in the web GUI).
      - The module stores it as the web GUI does, base64 encoded, and keeps the stored text when it holds the same object.
      - An empty dictionary removes it.
      - pfSense checks the Kea configuration before it starts Kea only when a DHCP server, a pool or a static mapping also
        has a custom configuration. Otherwise, a global configuration that Kea refuses keeps the DHCP server from starting.
    type: dict

author: Romain Tiennot (@RomainTie)
"""

EXAMPLES = r"""
- name: Register the DHCP leases and the static mappings in the DNS Resolver
  pfsensible.core.pfsense_dhcp_settings:
    dnsreg: true
    earlydnsreg: true

- name: Define a vendor option for the UniFi access points
  pfsensible.core.pfsense_dhcp_settings:
    custom_kea_config:
      option-def:
        - name: unifi-inform
          code: 2
          space: vendor-encapsulated-options-space
          type: string

- name: Remove the custom configuration of DHCPv6
  pfsensible.core.pfsense_dhcp_settings:
    ipprotocol: inet6
    custom_kea_config: {}
"""

RETURN = r"""
commands:
    description: Pseudo-CLI commands describing configuration changes.
    returned: always
    type: list
    elements: str
    sample: ["update dhcp_settings kea set dnsreg=True, earlydnsreg=True"]
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.core.plugins.module_utils.module_config_base import PFSenseModuleConfigBase
from ansible_collections.pfsensible.core.plugins.module_utils.dhcp_common import (
    DHCP_DNS_APPLY_PHP,
    DHCP6_DNS_APPLY_PHP,
    encode_custom_kea_config,
    fvalue_custom_kea_config,
)

DHCP_SETTINGS_ARGUMENT_SPEC = dict(
    ipprotocol=dict(type="str", choices=["inet", "inet6"], default="inet"),
    dnsreg=dict(type="bool"),
    earlydnsreg=dict(type="bool"),
    custom_kea_config=dict(type="dict"),
)

# The fields of <kea> (<kea6>) this module manages, in the order of the page
BOOL_FIELDS = ["dnsreg", "earlydnsreg"]
FIELDS = BOOL_FIELDS + ["custom_kea_config"]

# What the Apply button of the page does for the DHCP server
DHCP_SETTINGS_PHP_COMMAND = """
require_once("util.inc");
require_once("services.inc");
services_dhcpd_configure("{family}");
clear_subsystem_dirty("{subsystem}");
"""


class PFSenseDHCPSettingsModule(PFSenseModuleConfigBase):
    """module managing the general settings of the Kea DHCP server"""

    ##############################
    # unit tests
    #
    # Must be class method for unit test usage
    @staticmethod
    def get_argument_spec():
        """return argument spec"""
        return DHCP_SETTINGS_ARGUMENT_SPEC

    def __init__(self, module, pfsense=None):
        self.family = module.params.get("ipprotocol") or "inet"
        super(PFSenseDHCPSettingsModule, self).__init__(
            module,
            pfsense,
            name="pfsense_dhcp_settings",
            root="pfsense",
            node="kea6" if self.family == "inet6" else "kea",
            bool_style="absent/present",
        )
        self.dns_changed = False

    ##############################
    # params processing
    #
    def _params_to_obj(self):
        """return a dict from module params"""
        config_elt = self.pfsense.get_element(self.node, root_elt=self.root_elt)
        stored = config_elt.findtext("custom_kea_config") if config_elt is not None else None

        obj = super(PFSenseDHCPSettingsModule, self)._params_to_obj()
        obj.pop("ipprotocol", None)

        wanted = self.params.get("custom_kea_config")
        if wanted is not None:
            # As dhcp_do_settings_post() does, an empty configuration removes the field
            obj.pop("custom_kea_config", None)
            if wanted:
                obj["custom_kea_config"] = encode_custom_kea_config(wanted, stored)
        return obj

    def _get_params_to_remove(self):
        """the fields the web GUI removes when they are unticked or empty"""
        to_remove = super(PFSenseDHCPSettingsModule, self)._get_params_to_remove()
        if self.params.get("custom_kea_config") == {}:
            to_remove.append("custom_kea_config")
        return to_remove

    def run(self, params):
        if any(params.get(field) is not None for field in FIELDS):
            super(PFSenseDHCPSettingsModule, self).run(params)

    ##############################
    # Logging
    #
    def _get_obj_name(self):
        """return obj's name"""
        return self.node

    @staticmethod
    def _log_value(values, field):
        if field in BOOL_FIELDS:
            return "True" if field in values else "False"
        return "'{0}'".format(fvalue_custom_kea_config(values.get(field) or ""))

    def _log_fields(self, before=None):
        """generate pseudo-CLI command fields parameters"""
        after = self.diff["after"]
        before = before or {}
        fields = []
        for field in FIELDS:
            if self._log_value(before, field) != self._log_value(after, field):
                fields.append("{0}={1}".format(field, self._log_value(after, field)))
        return ", ".join(fields)

    ##############################
    # run
    #
    def _run_post(self):
        before, after = self.diff["before"], self.diff["after"]
        self.dns_changed = any((field in before) != (field in after) for field in BOOL_FIELDS)

    def _update(self):
        """make the target pfsense reload, as dhcp_apply_changes() or dhcp6_apply_changes() does"""
        if self.dns_changed:
            return self.pfsense.phpshell(DHCP6_DNS_APPLY_PHP if self.family == "inet6" else DHCP_DNS_APPLY_PHP)
        return self.pfsense.phpshell(DHCP_SETTINGS_PHP_COMMAND.format(family=self.family, subsystem="dhcpd6" if self.family == "inet6" else "dhcpd"))


def main():
    module = AnsibleModule(argument_spec=DHCP_SETTINGS_ARGUMENT_SPEC, supports_check_mode=True)

    pfmodule = PFSenseDHCPSettingsModule(module)
    # Pass params for testing framework
    pfmodule.run(module.params)
    pfmodule.commit_changes()


if __name__ == "__main__":
    main()
