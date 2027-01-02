#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2018-2022, Orion Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

ANSIBLE_METADATA = {"metadata_version": "1.1", "status": ["preview"], "supported_by": "community"}

DOCUMENTATION = """
---
module: pfsense_authserver_radius
version_added: 0.5.0
short_description: Manage pfSense RADIUS authentication servers
description:
  >
    Manage pfSense RADIUS authentication servers
author: Orion Poplawski (@opoplawski)
notes:
  - When shell authentication is enabled and this server is selected, creating, updating or deleting it refreshes PAM and C(/etc/radius.conf).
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
  auth_port:
    description: RADIUS authentication port
    default: 1812
    type: int
  acct_port:
    description: RADIUS accounting port
    default: 1813
    type: int
  protocol:
    description: RADIUS protocol
    default: MSCHAPv2
    choices: [ "PAP", "CHAP_MD5", "MSCHAPv1", "MSCHAPv2" ]
    type: str
  secret:
    description: RADIUS secret
    type: str
  timeout:
    description: Server timeout in seconds
    default: 5
    type: int
  nasip_attribute:
    description: IP to use for the "NAS-IP-Address" attribute during RADIUS Acccess-Requests, must be an interface name
    default: lan
    type: str
  msg_auth:
    description:
      - Send the Message-Authenticator attribute in the RADIUS Access-Requests. Some legacy RADIUS servers need it turned off.
      - >
        pfSense sends the attribute only when the C(disable_radius_msg_auth) element is absent. As the webGUI does (Disable Message Authenticator),
        V(true) removes the element and V(false) writes it empty.
      - When omitted, the stored setting is kept, and a new server sends the attribute.
      - The pfSense configuration upgrade that added the setting turned the attribute off on the RADIUS servers that already existed.
      - pfSense versions older than CE 2.9.0 and Plus 26.03 ignore it.
    type: bool
    version_added: "0.8.0"
"""

EXAMPLES = """
- name: Add adservers authentication server
  pfsense_authserver_radius:
    name: RADIUS
    host: radius.example.com
    secret: password
    nasip_attribute: lan
    state: present

- name: Remove RADIUS authentication server
  pfsense_authserver_radius:
    name: RADIUS
    state: absent
"""

RETURN = """

"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.core.plugins.module_utils.module_base import PFSenseModuleBase


AUTHSERVER_RADIUS_SPEC = {
    "name": {"required": True, "type": "str"},
    "state": {
        "default": "present",
        "choices": ["present", "absent"],
    },
    "host": {"type": "str"},
    "auth_port": {"default": "1812", "type": "int"},
    "acct_port": {"default": "1813", "type": "int"},
    "protocol": {
        "default": "MSCHAPv2",
        "choices": ["PAP", "CHAP_MD5", "MSCHAPv1", "MSCHAPv2"],
    },
    "secret": {"type": "str", "no_log": True},
    "timeout": {"default": "5", "type": "int"},
    "nasip_attribute": {"default": "lan", "type": "str"},
    "msg_auth": {"type": "bool"},
}

# The options, and where they are stored
AUTHSERVER_RADIUS_FIELDS = [
    ("host", "host"),
    ("auth_port", "radius_auth_port"),
    ("acct_port", "radius_acct_port"),
    ("protocol", "radius_protocol"),
    ("secret", "radius_secret"),
    ("timeout", "radius_timeout"),
    ("nasip_attribute", "radius_nasip_attribute"),
]

REDACTED = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"
REDACTED_PREVIOUS = "(previous value)"


class PFSenseAuthserverRADIUSModule(PFSenseModuleBase):
    """module managing pfsense RADIUS authentication"""

    @staticmethod
    def get_argument_spec():
        """return argument spec"""
        return AUTHSERVER_RADIUS_SPEC

    def __init__(self, module, pfsense=None):
        super(PFSenseAuthserverRADIUSModule, self).__init__(
            module,
            pfsense,
            key="name",
            map_param=[(param, field) for param, field in AUTHSERVER_RADIUS_FIELDS if param != field],
            arg_route={"msg_auth": {"parse": PFSenseAuthserverRADIUSModule._parse_msg_auth}},
        )
        self.name = "pfsense_authserver_radius"
        self.root_elt = self.pfsense.get_element("system")
        self.authservers = self.root_elt.findall("authserver")

    ##############################
    # params processing
    #
    def _validate_params(self):
        """do some extra checks on input parameters"""

        if int(self.params["timeout"]) < 1:
            self.module.fail_json(msg="timeout {0} must be greater than 1".format(self.params["timeout"]))

    def _parse_msg_auth(self, name, params, obj):
        # Stored inverted, as the webGUI does: false writes an empty element, and _get_params_to_remove() removes it for true
        if not params[name]:
            obj["disable_radius_msg_auth"] = ""

    ##############################
    # XML processing
    #
    def _find_target(self):
        result = self.root_elt.findall("authserver[name='{0}'][type='radius']".format(self.obj["name"]))
        if len(result) == 1:
            return result[0]
        elif len(result) > 1:
            self.module.fail_json(msg="Found multiple radius authentication servers for name {0}.".format(self.obj["name"]))
        else:
            return None

    def _find_this_index(self):
        return self.authservers.index(self.target_elt)

    def _create_target(self):
        """create the XML target_elt"""
        self.obj["type"] = "radius"
        elt = self.pfsense.new_element("authserver")
        elt.append(self.pfsense.new_element("refid", text=self.pfsense.uniqid()))
        return elt

    def _copy_and_add_target(self):
        """populate the XML target_elt"""
        self.pfsense.copy_dict_to_element(self.obj, self.target_elt)
        self.diff["after"] = self.obj
        if len(self.authservers) > 0:
            self.root_elt.insert(list(self.root_elt).index(self.authservers[len(self.authservers) - 1]), self.target_elt)
        else:
            self.root_elt.append(self.target_elt)

    def _get_params_to_remove(self):
        """Return fields to remove during an update"""
        to_remove = super(PFSenseAuthserverRADIUSModule, self)._get_params_to_remove()
        # pfSense sends the Message-Authenticator attribute when the element is absent
        if self.params.get("msg_auth"):
            to_remove.append("disable_radius_msg_auth")
        return to_remove

    ##############################
    # run
    #
    def _update(self):
        """Refresh PAM from the saved configuration for the selected shell authentication server."""
        # An empty shellauth element enables shell authentication.
        if self.root_elt.find("webgui/shellauth") is None or self.root_elt.findtext("webgui/authmode") != self.obj["name"]:
            return (0, "", "")

        # PAM reads the shared secret from config.xml. Keep PHP diagnostics out of the task result.
        rc, _stdout, _stderr = self.pfsense.phpshell("require_once('auth.inc');\nset_pam_auth();", debug=False)
        if rc:
            self.module.fail_json(msg="RADIUS configuration was saved, but pfSense could not refresh PAM", changed=True, rc=rc)
        return (0, "", "")

    def _run_post(self):
        # The diff holds the stored server. Ansible only hides the secret given to this task: hide the stored one too, and
        # give the previous secret another placeholder so that the diff still shows a change
        before, after = dict(self.diff["before"]), dict(self.diff["after"])
        if before.get("radius_secret"):
            before["radius_secret"] = REDACTED_PREVIOUS if after.get("radius_secret") and after["radius_secret"] != before["radius_secret"] else REDACTED
        if after.get("radius_secret"):
            after["radius_secret"] = REDACTED
        self.diff["before"], self.diff["after"] = before, after

    ##############################
    # Logging
    #
    def _get_obj_name(self):
        """return obj's name"""
        return "'{0}'".format(self.obj["name"])

    def _log_fields(self, before=None):
        """generate pseudo-CLI command fields parameters to create an obj"""
        values = ""
        for param, field in AUTHSERVER_RADIUS_FIELDS:
            if before is None:
                values += self.format_cli_field(self.obj, field, fname=param)
            else:
                values += self.format_updated_cli_field(self.diff["after"], before, field, fname=param, add_comma=(values))
        # True when pfSense sends the Message-Authenticator attribute, logged when given or changed
        if before is None:
            if self.params.get("msg_auth") is not None:
                values += ", msg_auth={0}".format(self.params["msg_auth"])
        elif ("disable_radius_msg_auth" in self.diff["after"]) != ("disable_radius_msg_auth" in before):
            values += "{0}msg_auth={1}".format(", " if values else "", "disable_radius_msg_auth" not in self.diff["after"])
        return values

    def format_cli_field(self, after, field, *args, **kwargs):
        if field == "radius_secret" and after.get(field):
            after = dict(after, radius_secret=REDACTED)
        return super(PFSenseAuthserverRADIUSModule, self).format_cli_field(after, field, *args, **kwargs)


def main():
    module = AnsibleModule(
        argument_spec=AUTHSERVER_RADIUS_SPEC,
        required_if=[
            ["state", "present", ["host", "secret"]],
        ],
        supports_check_mode=True,
    )

    pfmodule = PFSenseAuthserverRADIUSModule(module)
    pfmodule.run(module.params)
    pfmodule.commit_changes()


if __name__ == "__main__":
    main()
