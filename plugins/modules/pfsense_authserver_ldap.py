#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2018-2024, Orion Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

ANSIBLE_METADATA = {"metadata_version": "1.1", "status": ["preview"], "supported_by": "community"}

DOCUMENTATION = """
---
module: pfsense_authserver_ldap
version_added: 0.1.0
short_description: Manage pfSense LDAP authentication servers
description:
  >
    Manage pfSense LDAP authentication servers
author: Orion Poplawski (@opoplawski)
notes:
options:
  name:
    description: The name of the authentication server
    required: true
    type: str
  state:
    description: State in which to leave the authentication server
    default: 'present'
    choices: [ "present", "absent" ]
    type: str
  host:
    description: The hostname or IP address of the authentication server
    required: false
    type: str
  port:
    description: Port to connect to
    default: '389'
    type: str
  transport:
    description: Transport to use
    choices: [ "tcp", "starttls", "ssl" ]
    type: str
  ca:
    description: Certificate Authority
    default: global
    type: str
  protver:
    description: LDAP protocol version
    default: '3'
    choices: [ "2", "3" ]
    type: str
  timeout:
    description: Server timeout in seconds
    default: '25'
    type: str
  scope:
    description: Search scope
    choices: [ 'one', 'subtree' ]
    type: str
  basedn:
    description: Search base DN
    type: str
  authcn:
    description: Authentication containers added to basedn
    required: false
    type: str
  extended_enabled:
    description: Enable extended query
    default: False
    type: bool
  extended_query:
    description: Extended query
    default: ''
    type: str
  binddn:
    description: Search bind DN
    type: str
  bindpw:
    description: Search bind password
    type: str
  attr_user:
    description: LDAP User naming attribute
    default: cn
    type: str
  attr_group:
    description: LDAP Group naming attribute
    default: cn
    type: str
  attr_member:
    description: LDAP Group member naming attribute
    default: member
    type: str
  attr_groupobj:
    description: LDAP Group objectClass naming attribute
    default: posixGroup
    type: str
  ldap_rfc2307:
    description: LDAP Server uses RFC 2307 style group membership (RFC 2307bis when False)
    type: bool
  ldap_rfc2307_userdn:
    description: Use DN for username search.
    type: bool
  ldap_utf8:
    description: UTF8 encode LDAP parameters before sending them to the server.
    type: bool
  ldap_nostrip_at:
    description: Do not strip away parts of the username after the @ symbol
    type: bool
  ldap_pam_groupdn:
    description: Shell Authentication Group DN.
    type: str
  ldap_allow_unauthenticated:
    description: Allow unauthenticated bind. Defaults to true on creation. Omit to preserve the current setting on updates.
    type: bool
"""

EXAMPLES = """
- name: Add adservers authentication server
  pfsense_authserver_ldap:
    name: AD
    host: adserver.example.com
    port: 636
    transport: ssl
    scope: subtree
    authcn: cn=users
    basedn: dc=example,dc=com
    binddn: cn=bind,ou=Service Accounts,dc=example,dc=com
    bindpw: "{{ vaulted_bindpw }}"
    attr_user: samAccountName
    attr_member: memberOf
    attr_groupobj: group
    state: present

- name: Remove LDAP authentication server
  pfsense_authserver_ldap:
    name: AD
    state: absent
"""

RETURN = """

"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.core.plugins.module_utils.module_base import PFSenseModuleBase

PFSENSE_AUTHSERVER_LDAP_SPEC = {
    "name": {"required": True, "type": "str"},
    "state": {"default": "present", "choices": ["present", "absent"]},
    "host": {"type": "str"},
    "port": {"default": "389", "type": "str"},
    "transport": {"choices": ["tcp", "starttls", "ssl"]},
    "ca": {"default": "global", "type": "str"},
    "protver": {"default": "3", "choices": ["2", "3"]},
    "timeout": {"default": "25", "type": "str"},
    "scope": {"choices": ["one", "subtree"]},
    "basedn": {"required": False, "type": "str"},
    "authcn": {"required": False, "type": "str"},
    "extended_enabled": {"default": False, "type": "bool"},
    "extended_query": {"default": "", "type": "str"},
    "binddn": {"required": False, "type": "str"},
    "bindpw": {"required": False, "type": "str"},
    "attr_user": {"default": "cn", "type": "str"},
    "attr_group": {"default": "cn", "type": "str"},
    "attr_member": {"default": "member", "type": "str"},
    "attr_groupobj": {"default": "posixGroup", "type": "str"},
    "ldap_pam_groupdn": {"required": False, "type": "str"},
    "ldap_utf8": {"required": False, "type": "bool"},
    "ldap_nostrip_at": {"required": False, "type": "bool"},
    "ldap_rfc2307": {"required": False, "type": "bool"},
    "ldap_rfc2307_userdn": {"required": False, "type": "bool"},
    "ldap_allow_unauthenticated": {"required": False, "type": "bool"},
}

AUTHSERVER_LDAP_PHP_COMMAND = """
require_once('auth.inc');
if (config_path_enabled('system/webgui', 'shellauth') &&
  (config_get_path('system/webgui/authmode') == '{name}')) {{
    set_pam_auth();
}}
"""


class PFSenseAuthserverLDAPModule(PFSenseModuleBase):
    """module managing pfsense LDAP authentication"""

    ##############################
    # unit tests
    #
    # Must be class method for unit test usage
    @staticmethod
    def get_argument_spec():
        """return argument spec"""
        return PFSENSE_AUTHSERVER_LDAP_SPEC

    def __init__(self, module, pfsense=None):
        super(PFSenseAuthserverLDAPModule, self).__init__(
            module,
            pfsense,
            name="pfsense_authserver_ldap",
            root="system",
            node="authserver",
            key="name",
            bool_style="absent/present",
            bool_values={"extended_enabled": ("", "yes")},
            map_param=[
                (param, "ldap_" + param)
                for param in (
                    "port",
                    "protver",
                    "timeout",
                    "scope",
                    "basedn",
                    "authcn",
                    "extended_enabled",
                    "extended_query",
                    "binddn",
                    "bindpw",
                    "attr_user",
                    "attr_group",
                    "attr_member",
                    "attr_groupobj",
                )
            ]
            + [("transport", "ldap_urltype")],
            non_xml_params=("ca",),
            param_force={"basedn": None, "ldap_pam_groupdn": None},
            arg_route={
                "transport": {"parse": PFSenseAuthserverLDAPModule._parse_transport},
                "binddn": {"parse": PFSenseAuthserverLDAPModule._parse_bind_argument},
                "bindpw": {"parse": PFSenseAuthserverLDAPModule._parse_bind_argument},
            },
            have_refid=True,
            create_default={"ldap_allow_unauthenticated": ""} if module.params.get("ldap_allow_unauthenticated") is None else {},
        )

    ##############################
    # params processing
    #
    def _validate_params(self):
        """do some extra checks on input parameters"""

        if int(self.params["timeout"]) < 1:
            self.module.fail_json(msg="timeout {0} must be greater than 1".format(self.params["timeout"]))

    def _parse_transport(self, name, params, obj):
        transport = params[name]
        if self.pfsense.config_version >= 20.1:
            urltypes = {"tcp": "Standard TCP", "starttls": "STARTTLS Encrypted", "ssl": "SSL/TLS Encrypted"}
        else:
            urltypes = {"tcp": "TCP - Standard", "starttls": "TCP - STARTTLS", "ssl": "SSL - Encrypted"}
        obj[name] = urltypes[transport]
        obj["ldap_caref"] = self.pfsense.get_caref(params["ca"])
        if transport != "tcp" and obj["ldap_caref"] is None:
            self.module.fail_json(msg="Could not find CA '%s'" % (params["ca"]))

    def _parse_bind_argument(self, name, params, obj):
        if params[name]:
            obj[name] = params[name]

    ##############################
    # XML processing
    #
    def _create_target(self):
        self.obj["type"] = "ldap"
        return super(PFSenseAuthserverLDAPModule, self)._create_target()

    def _find_target(self):
        result = self.root_elt.findall("authserver[name='{0}'][type='ldap']".format(self.obj["name"]))
        if len(result) == 1:
            return result[0]
        elif len(result) > 1:
            self.module.fail_json(msg="Found multiple ldap authentication servers for name {0}.".format(self.obj["name"]))
        else:
            return None

    ##############################
    # run
    #
    def _update(self):
        """update system configuration if needed"""
        return self.pfsense.phpshell(AUTHSERVER_LDAP_PHP_COMMAND.format(name=self.obj["name"]))


def main():
    module = AnsibleModule(
        argument_spec=PFSENSE_AUTHSERVER_LDAP_SPEC,
        required_if=[
            ["state", "present", ["host", "port", "transport", "scope", "authcn"]],
        ],
        supports_check_mode=True,
    )

    pfmodule = PFSenseAuthserverLDAPModule(module)
    pfmodule.run(module.params)
    pfmodule.commit_changes()


if __name__ == "__main__":
    main()
