#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2024, David Rosado <davidrosza0@gmail.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

ANSIBLE_METADATA = {"metadata_version": "6.1", "status": ["preview"], "supported_by": "community"}

DOCUMENTATION = """
---
module: pfsense_dhcp_server
version_added: "0.7.0"
author: "David Rosado (@davrosza)"
short_description: Manage pfSense DHCP servers
description:
  - Manage DHCP servers on pfSense
notes:
  - With the Kea backend, when a change alters which leases or static mappings the DNS Resolver registers, the module
    reconfigures the DNS Resolver (or the DNS Forwarder), which also reconfigures the DHCP server, as the Apply button of
    the web GUI does. Otherwise, it reconfigures the DHCP server only.
options:
  state:
    description: State in which to leave the DHCP server
    choices: [ 'present', 'absent' ]
    default: 'present'
    type: str
  interface:
    description: Interface on which to configure the DHCP server
    required: true
    type: str
  enable:
    description: Enable DHCP server on the interface
    type: bool
    default: true
  range_from:
    description: Start of IP address range
    type: str
  range_to:
    description: End of IP address range
    type: str
  failover_peerip:
    description: Failover peer IP address
    type: str
  defaultleasetime:
    description: Default lease time in seconds
    type: int
  maxleasetime:
    description: Maximum lease time in seconds
    type: int
  netmask:
    description: Subnet mask
    type: str
  gateway:
    description: Gateway IP address
    type: str
  domain:
    description: Domain name
    type: str
  domainsearchlist:
    description: Domain search list
    type: str
  dnsregpolicy:
    description:
      - Registration of the leases of this server in the DNS Resolver, with the Kea backend ("DNS Registration" in the web GUI).
      - V(default) follows the DNS Registration setting of Services > DHCP Server > Settings. V(enable) and V(disable) override it.
      - When not set, the current setting is left unchanged. pfSense reads a missing setting as V(default).
    type: str
    choices: [ 'default', 'enable', 'disable' ]
    version_added: 0.8.0
  earlydnsregpolicy:
    description:
      - Early registration of the static mappings of this server in the DNS Resolver, with the Kea backend ("Early DNS
        Registration" in the web GUI). The DNS Resolver then gets the static mappings that have a hostname and an IP
        address before their first lease.
      - V(default) follows the Early DNS Registration setting of Services > DHCP Server > Settings. V(enable) and
        V(disable) override it, and each static mapping can override this policy.
      - When not set, the current setting is left unchanged. pfSense reads a missing setting as V(default).
    type: str
    choices: [ 'default', 'enable', 'disable' ]
    version_added: 0.8.0
  ddnsdomain:
    description: DDNS domain
    type: str
  ddnsdomainprimary:
    description: DDNS domain primary server
    type: str
  ddnsdomainprimaryport:
    description:
      - Port of the primary DDNS server, from 1 to 65535. An empty string clears it.
      - When not set, the current setting is left unchanged.
    type: str
    version_added: 0.8.0
  ddnsdomainsecondary:
    description:
      - Secondary DDNS server, an IPv4 or IPv6 address. An empty string clears it.
      - When not set, the current setting is left unchanged.
    type: str
    version_added: 0.8.0
  ddnsdomainsecondaryport:
    description:
      - Port of the secondary DDNS server, from 1 to 65535. An empty string clears it.
      - When not set, the current setting is left unchanged.
    type: str
    version_added: 0.8.0
  ddnsdomainkeyname:
    description: DDNS domain key name
    type: str
  ddnsdomainkeyalgorithm:
    description: DDNS domain key algorithm
    type: str
    choices: [ 'hmac-md5', 'hmac-sha1', 'hmac-sha224', 'hmac-sha256', 'hmac-sha384', 'hmac-sha512' ]
    default: hmac-md5
  ddnsdomainkey:
    description: DDNS domain key
    type: str
  mac_allow:
    description: Allowed MAC addresses. Omit this option or pass an empty list to clear the allow list.
    type: list
    elements: str
  mac_deny:
    description: Denied MAC addresses. Omit this option or pass an empty list to clear the deny list.
    type: list
    elements: str
  ddnsclientupdates:
    description: DDNS client updates
    type: str
    default: 'allow'
    choices: [ 'allow', 'deny', 'ignore' ]
  tftp:
    description: TFTP server
    type: str
  ldap:
    description: LDAP server
    type: str
  netboot:
    description:
      - Enable network booting ("Enable Network Booting" in the web GUI).
      - Without it, pfSense does not give O(nextserver), O(filename), O(filename32), O(filename64) and
        O(rootpath) to the DHCP clients.
      - When not set, the current setting is left unchanged.
    type: bool
    version_added: 0.8.0
  nextserver:
    description: Next server
    type: str
  filename:
    description: Filename
    type: str
  filename32:
    description: 32-bit filename
    type: str
  filename64:
    description: 64-bit filename
    type: str
  filename32arm:
    description:
      - Boot file name of the 32-bit ARM clients, with network booting. An empty string clears it.
      - When not set, the current setting is left unchanged.
    type: str
    version_added: 0.8.0
  filename64arm:
    description:
      - Boot file name of the 64-bit ARM clients, with network booting. An empty string clears it.
      - When not set, the current setting is left unchanged.
    type: str
    version_added: 0.8.0
  uefihttpboot:
    description:
      - UEFI HTTP boot URL, given with network booting to the clients that identify as V(HTTPClient). An empty string clears it.
      - When not set, the current setting is left unchanged.
    type: str
    version_added: 0.8.0
  rootpath:
    description: Root path
    type: str
  numberoptions:
    description:
      - Additional BOOTP/DHCP options, with the ISC backend ("Custom DHCP Options" in the web GUI). With the Kea backend,
        use O(custom_kea_config) instead. pfSense does not give these options to the clients, and saving the server in the
        web GUI removes them.
      - Each value is checked for its type as the web GUI does, and stored base64 encoded.
      - When not set, or with an empty list, the options are removed.
      - Before 0.8.0, this option took a string, which pfSense could not read.
    type: list
    elements: dict
    suboptions:
      number:
        description: Option number, from 1 to 254.
        type: int
        required: true
      type:
        description: Type of the value.
        type: str
        default: text
        choices: [ 'text', 'string', 'boolean', 'unsigned integer 8', 'unsigned integer 16', 'unsigned integer 32',
                   'signed integer 8', 'signed integer 16', 'signed integer 32', 'ip-address' ]
      value:
        description:
          - Value of the option. A V(string) is quoted, or octets in hexadecimal separated by colons. A V(boolean) is
            V(true), V(false), V(on) or V(off). An V(ip-address) is an IPv4 address or a host name.
        type: str
        default: ''
  custom_kea_config:
    description:
      - JSON object whose keys pfSense merges into the subnet of this server in the Kea DHCPv4 configuration ("Custom
        Configuration" in the web GUI), with the Kea backend.
      - The module stores it as the web GUI does, base64 encoded, and keeps the stored text when it holds the same object.
      - An empty dictionary clears it. When not set, the current setting is left unchanged.
      - pfSense checks the resulting configuration with Kea. If Kea refuses it, pfSense starts Kea without any custom
        configuration and raises a notice.
    type: dict
    version_added: 0.8.0
  ignorebootp:
    description: Disable BOOTP
    type: bool
  denyunknown:
    description: >
      Enable DHCP to ignore unknown clients. Choices are `disabled` - "Allow all clients", `enabled` - "Allow known clients from any
      interface", and `class` - "Allow known clients from only this interface".  Default is `disabled`.
    type: str
    choices: ['disabled', 'enabled', 'class']
  nonak:
    description: Ignore denied clients
    type: bool
  ignoreclientuids:
    description: Ignore client identifiers
    type: bool
  staticarp:
    description: Enable Static ARP entries
    type: bool
  dhcpleaseinlocaltime:
    description:
      - Show the lease times in local time instead of UTC, with the ISC backend ("Time format change" in the web GUI).
      - pfSense applies it when any DHCP server has it. As the web GUI does, the module sets it on every DHCP server, or
        removes it from all of them.
      - When not set, the current setting is left unchanged.
      - Before 0.8.0, this option was named O(dhcpinlocaltime) and wrote a field that pfSense does not read. The module
        removes that field.
    type: bool
    aliases: [ dhcpinlocaltime ]
    version_added: 0.8.0
  statsgraph:
    description: Enable monitoring graphs for lease DHCP statistics
    type: bool
  disablepingcheck:
    description: Enable DHCP ping check
    type: bool
  winsserver:
    description: The WINS server
    type: list
    elements: str
  dnsserver:
    description: The dns server
    type: list
    elements: str
  ntpserver:
    description: The ntpserver
    type: list
    elements: str
"""

EXAMPLES = """
- name: Configure DHCP server on IOT interface
  pfsense_dhcp_server:
    interface: IOT
    enable: true
    range_from: 192.168.1.100
    range_to: 192.168.1.200
    netmask: 255.255.255.0
    gateway: 192.168.1.1
    domain: example.com
    defaultleasetime: 86400
    maxleasetime: 172800

- name: Boot the LAN clients from a PXE server
  pfsense_dhcp_server:
    interface: lan
    enable: true
    range_from: 192.168.1.100
    range_to: 192.168.1.200
    netboot: true
    nextserver: 192.168.1.10
    filename: ipxe.efi

- name: Register the LAN leases in the DNS Resolver and give a TFTP server name, with Kea
  pfsense_dhcp_server:
    interface: lan
    enable: true
    range_from: 192.168.1.100
    range_to: 192.168.1.200
    dnsregpolicy: enable
    custom_kea_config:
      option-data:
        - name: tftp-server-name
          data: tftp.example.org

- name: Remove DHCP server from opt1 interface
  pfsense_dhcp_server:
    interface: opt1
    state: absent
"""

RETURN = """
commands:
    description: The set of commands that would be pushed to the remote device.
    returned: always
    type: list
    sample: [
        "create dhcp_server 'IOT', range_from='192.168.1.100', range_to='192.168.1.200', enable='True'",
        "update dhcp_server 'IOT' set domain='example.com'",
        "delete dhcp_server 'opt1'"
    ]
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.core.plugins.module_utils.dhcp_server import PFSenseDHCPServerModule, DHCPSERVER_ARGUMENT_SPEC


def main():
    module = AnsibleModule(argument_spec=DHCPSERVER_ARGUMENT_SPEC, supports_check_mode=True)
    pfmodule = PFSenseDHCPServerModule(module)
    pfmodule.run(module.params)
    pfmodule.commit_changes()


if __name__ == "__main__":
    main()
