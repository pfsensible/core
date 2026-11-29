#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2023, Carlos Rodrigues <cmarodrigues@gmail.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

ANSIBLE_METADATA = {"metadata_version": "1.1", "status": ["preview"], "supported_by": "community"}

DOCUMENTATION = """
---
module: pfsense_dhcp_static
version_added: "0.5.0"
author: Carlos Rodrigues (@cmarodrigues)
short_description: Manage pfSense DHCP static mapping
description:
  - Manage pfSense DHCP static mapping
notes:
  - With the Kea backend, when a change alters the host entry the DNS Resolver gets for the mapping before its first lease
    (O(earlydnsregpolicy)), the module reconfigures the DNS Resolver (or the DNS Forwarder), which also reconfigures the
    DHCP server, as the Apply button of the web GUI does. Otherwise, it reconfigures the DHCP server only.
options:
  name:
    description: The client name identifier.  At least one of I(name) or I(macaddr) is required.
    type: str
    aliases:
      - cid
  netif:
    description: >
      The network interface.  This defaults to the only enabled DHCP interface if there is only one.
    type: str
  macaddr:
    description:
      - The MAC address. At least one of I(name) or I(macaddr) is required.
      - The module matches MAC addresses case-insensitively and stores them in lowercase.
    type: str
  ipaddr:
    description: The IP address
    type: str
  hostname:
    description: The hostname
    type: str
  descr:
    description: The description
    type: str
  earlydnsregpolicy:
    description:
      - Early registration of this mapping in the DNS Resolver, with the Kea backend ("Early DNS Registration" in the web
        GUI). The DNS Resolver then gets the mapping, when it has a hostname and an IP address, before its first lease.
      - V(default) follows the policy of the DHCP server. V(enable) and V(disable) override it.
      - When not set, the current setting is left unchanged. pfSense reads a missing setting as V(default).
    type: str
    choices: [ 'default', 'enable', 'disable' ]
    version_added: 0.8.0
  filename:
    description: The filename
    type: str
  rootpath:
    description: The root path
    type: str
  defaultleasetime:
    description: The default lease time
    type: str
  maxleasetime:
    description: The max lease time
    type: str
  gateway:
    description: The gateway
    type: str
  domain:
    description: The domain
    type: str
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
  domainsearchlist:
    description: The domain search list servers
    type: str
  ddnsdomain:
    description: The ddns domain
    type: str
  ddnsdomainprimary:
    description: The ddns primary domain
    type: str
  ddnsdomainsecondary:
    description: The ddns secondary domain
    type: str
  ddnsdomainkeyname:
    description: The ddns domain key name
    type: str
  ddnsdomainkeyalgorithm:
    description: The ddns key algorithm
    type: str
    choices: [ 'hmac-md5', 'hmac-sha1', 'hmac-sha224', 'hmac-sha256', 'hmac-sha384', 'hmac-sha512' ]
  ddnsdomainkey:
    description: The ddns domain key
    type: str
  tftp:
    description: The TFTP server
    type: str
  ldap:
    description: The ldap server
    type: str
  nextserver:
    description: The next server
    type: str
  filename32:
    description: The filename for 32bits
    type: str
  filename64:
    description: The filename for 64bits
    type: str
  filename32arm:
    description: The filename for 32arm
    type: str
  filename64arm:
    description: The filename for 64arm
    type: str
  uefihttpboot:
    description: UEFI HTTPBoot URL
    type: str
    version_added: "0.5.2"
  numberoptions:
    description:
      - Additional BOOTP/DHCP options, with the ISC backend ("Custom DHCP Options" in the web GUI). With the Kea backend,
        use O(custom_kea_config) instead. pfSense does not give these options to the clients, and saving the mapping in the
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
      - JSON object whose keys pfSense merges into the reservation of this mapping in the Kea DHCPv4 configuration
        ("Custom Configuration" in the web GUI), with the Kea backend.
      - The module stores it as the web GUI does, base64 encoded, and keeps the stored text when it holds the same object.
      - An empty dictionary clears it. When not set, the current setting is left unchanged.
      - pfSense checks the resulting configuration with Kea. If Kea refuses it, pfSense starts Kea without any custom
        configuration and raises a notice.
    type: dict
    version_added: 0.8.0
  arp_table_static_entry:
    description: Create an ARP Table Static Entry for this MAC & IP Address pair
    type: bool
    required: false
    default: false
  state:
    description: State in which to leave the configuration
    default: present
    choices: [ "present", "absent" ]
    type: str
"""

EXAMPLES = """
- name: Create DHCP static mapping
  pfsense_dhcp_static:
    name: "test"
    macaddr: "aa:aa:aa:aa:aa:aa"
    ipaddr: "192.168.1.10"
    state: present

- name: Register a printer in the DNS Resolver before its first lease, with Kea
  pfsense_dhcp_static:
    name: printer
    macaddr: "aa:aa:aa:aa:aa:ab"
    ipaddr: "192.168.1.11"
    hostname: printer
    earlydnsregpolicy: enable
    custom_kea_config:
      option-data:
        - name: tftp-server-name
          data: tftp.example.org

- name: Remove DHCP static mapping
  pfsense_dhcp_static:
    name: "test"
    state: absent
"""

RETURN = """
netif:
    description: The selected interface
    returned: success
    type: str
    sample: 'lan'
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.core.plugins.module_utils.dhcp_static import (
    PFSenseDHCPStaticModule,
    DHCP_STATIC_ARGUMENT_SPEC,
    DHCP_STATIC_REQUIRED_IF,
    DHCP_STATIC_REQUIRED_ONE_OF,
)


def main():
    module = AnsibleModule(
        argument_spec=DHCP_STATIC_ARGUMENT_SPEC, required_if=DHCP_STATIC_REQUIRED_IF, required_one_of=DHCP_STATIC_REQUIRED_ONE_OF, supports_check_mode=True
    )

    pfmodule = PFSenseDHCPStaticModule(module)
    pfmodule.run(module.params)
    pfmodule.commit_changes()


if __name__ == "__main__":
    main()
