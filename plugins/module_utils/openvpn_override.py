# -*- coding: utf-8 -*-

# Copyright: (c) 2020-2022, Orion Poplawski <orion@nwra.com>
# Copyright: (c) 2020, Frederic Bor <frederic.bor@wanadoo.fr>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type
from ansible_collections.pfsensible.core.plugins.module_utils.module_base import PFSenseModuleBase
from ansible_collections.pfsensible.core.plugins.module_utils.openvpn_netbios import (
    OPENVPN_NETBIOS_ARGUMENT_SPEC,
    OPENVPN_NETBIOS_FIELDS,
    add_netbios_options,
    netbios_fields_to_remove,
    validate_netbios,
)


OPENVPN_OVERRIDE_ARGUMENT_SPEC = dict(
    name=dict(required=True, type="str"),
    state=dict(default="present", choices=["present", "absent"]),
    server_list=dict(default=None, type="list", elements="str"),
    disable=dict(default=False, required=False, type="bool"),
    descr=dict(default=None, required=False, type="str"),
    block=dict(default=False, required=False, type="bool"),
    tunnel_network=dict(default=None, required=False, type="str"),
    tunnel_networkv6=dict(default=None, required=False, type="str"),
    local_network=dict(default=None, required=False, type="str"),
    local_networkv6=dict(default=None, required=False, type="str"),
    remote_network=dict(default=None, required=False, type="str"),
    remote_networkv6=dict(default=None, required=False, type="str"),
    gwredir=dict(default=False, required=False, type="bool"),
    push_reset=dict(default=False, required=False, type="bool"),
    **OPENVPN_NETBIOS_ARGUMENT_SPEC,
    wins_server_enable=dict(type="bool"),
    custom_options=dict(default=None, required=False, type="str"),
)

OPENVPN_OVERRIDE_REQUIRED_IF = []

OPENVPN_OVERRIDE_PHP_COMMAND_PREFIX = """
require_once('openvpn.inc');
$csc = config_get_path('openvpn/openvpn-csc')[{idx}];
"""

OPENVPN_OVERRIDE_PHP_COMMAND_SET = (
    OPENVPN_OVERRIDE_PHP_COMMAND_PREFIX
    + """
openvpn_resync_csc($csc);
"""
)

# Run once config.xml no longer holds the override: openvpn_delete_csc() only needs these two fields.
OPENVPN_OVERRIDE_PHP_COMMAND_DEL = """
require_once('openvpn.inc');
openvpn_delete_csc(array('common_name' => {common_name}, 'server_list' => {server_list}));
"""


def php_string(value):
    """return value as a single-quoted PHP string"""
    return "'" + (value or "").replace("\\", "\\\\").replace("'", "\\'") + "'"


class PFSenseOpenVPNOverrideModule(PFSenseModuleBase):
    """module managing pfSense OpenVPN Client Specific Overrides"""

    @staticmethod
    def get_argument_spec():
        """return argument spec"""
        return OPENVPN_OVERRIDE_ARGUMENT_SPEC

    ##############################
    # init
    #
    def __init__(self, module, pfsense=None):
        super(PFSenseOpenVPNOverrideModule, self).__init__(
            module,
            pfsense,
            key="common_name",
            bool_values={"disable": (None, ""), "block": ("", "yes"), "gwredir": (None, "yes"), "netbios_enable": ("", "yes")},
            map_param=[("name", "common_name"), ("descr", "description")],
            non_xml_params=OPENVPN_NETBIOS_FIELDS + ["wins_server_enable"],
            arg_route={
                "server_list": {"parse": PFSenseOpenVPNOverrideModule._parse_server_list},
            },
            param_force=dict.fromkeys(
                (
                    "descr",
                    "custom_options",
                    "tunnel_network",
                    "tunnel_networkv6",
                    "local_network",
                    "local_networkv6",
                    "remote_network",
                    "remote_networkv6",
                ),
                None,
            ),
        )
        self.argument_spec = OPENVPN_OVERRIDE_ARGUMENT_SPEC  # Also used with pfsense_openvpn_aggregate.
        self.param_force["server_list"] = ""
        self.bool_values["push_reset"] = ("", "yes") if self.pfsense.config_version < 23.4 else (None, "")
        self.name = "pfsense_openvpn_override"
        self.root_elt = self.pfsense.get_element("openvpn")
        self.obj = dict()

    ##############################
    # params processing
    #
    def get_server_vpnid(self, server):
        """Resolve an OpenVPN server description or VPN ID to its VPN ID."""
        server_text = str(server)
        field = "vpnid" if isinstance(server, int) or server_text.isdigit() else "description"
        matches = [elt for elt in self.root_elt.findall("openvpn-server") if elt.findtext(field) == server_text]
        if len(matches) > 1:
            self.module.fail_json(msg="Found multiple OpenVPN servers matching '%s'" % server)
        vpnid = matches[0].findtext("vpnid") if matches else None
        if not vpnid:
            self.module.fail_json(msg="Could not find openvpn server '%s'" % server)
        return vpnid

    def _parse_server_list(self, name, params, obj):
        server_list = [self.get_server_vpnid(server) for server in params[name]]
        obj[name] = ",".join(server_list)
        self.result["vpnids"] = server_list

    def _convert_params(self, obj=None):
        obj = super()._convert_params(obj)
        add_netbios_options(obj, self.params)
        return obj

    def _validate_params(self):
        """do some extra checks on input parameters"""
        params = self.params

        # check name
        self.pfsense.validate_string(params["name"], "openvpn_override")

        if params["state"] == "absent":
            return True

        validate_netbios(self.module, self.pfsense, params)
        if params["wins_server_enable"] is False and (params["wins_server1"] or params["wins_server2"]):
            self.module.fail_json(msg="WINS addresses cannot be used with wins_server_enable=false.")

        self.result["vpnids"] = []

        # check tunnel_networks - can be network alias or non-strict IP CIDR network
        self.pfsense.validate_openvpn_tunnel_network(params.get("tunnel_network"), "ipv4")
        self.pfsense.validate_openvpn_tunnel_network(params.get("tunnel_networkv6"), "ipv6")

        if params.get("local_network") and not self.pfsense.is_ipv4_network(params["local_network"]):
            self.module.fail_json(msg="A valid IPv4 network must be specified for local_network.")
        if params.get("remote_network") and not self.pfsense.is_ipv4_network(params["remote_network"]):
            self.module.fail_json(msg="A valid IPv4 network must be specified for remote_network.")
        for field in ("local_networkv6", "remote_networkv6"):
            for value in (params.get(field) or "").split(","):
                network = value.strip()
                if (
                    network
                    and not self.pfsense.is_ipv6_network(network, strict=False)
                    and self.pfsense.find_alias(network, "host") is None
                    and self.pfsense.find_alias(network, "network") is None
                ):
                    self.module.fail_json(msg=f"A valid IPv6 network or alias must be specified for {field}.")

    ##############################
    # XML processing
    #
    def _find_openvpn_csc(self, value, field="common_name"):
        """return openvpn-csc element"""
        for index, csc_elt in enumerate(self.root_elt.findall("openvpn-csc")):
            field_elt = csc_elt.find(field)
            if field_elt is not None and field_elt.text == value:
                return (csc_elt, index)
        return (None, -1)

    def _copy_and_update_target(self):
        """update the XML target_elt"""
        before = self.pfsense.element_to_dict(self.target_elt)
        changed = self.pfsense.copy_dict_to_element(self.obj, self.target_elt)
        if self._remove_deleted_params():
            changed = True

        self.diff["before"] = before
        if changed:
            self.diff["after"] = self.pfsense.element_to_dict(self.target_elt)
            self.result["changed"] = True
        else:
            self.diff["after"] = self.obj

        return (before, changed)

    def _create_target(self):
        """create the XML target_elt"""
        target_elt = self.pfsense.new_element("openvpn-csc")
        self.diff["before"] = ""
        self.diff["after"] = self.obj
        self.result["changed"] = True
        self.idx = len(self.root_elt.findall("openvpn-csc"))
        return target_elt

    def _find_target(self):
        """find the XML target_elt"""
        (target_elt, self.idx) = self._find_openvpn_csc(self.obj["common_name"])
        return target_elt

    def _get_params_to_remove(self):
        """returns the list of params to remove if they are not set"""
        params_to_remove = super()._get_params_to_remove()
        # Older modules wrote this GUI-only checkbox to config.xml.
        params_to_remove.append("wins_server_enable")
        params_to_remove.extend(netbios_fields_to_remove(self.params))
        return params_to_remove

    def _remove_target_elt(self):
        """delete target_elt from xml"""
        super(PFSenseOpenVPNOverrideModule, self)._remove_target_elt()
        self.diff["before"] = self.pfsense.element_to_dict(self.target_elt)

    ##############################
    # run
    #
    def _remove(self):
        """delete obj"""
        self.diff["after"] = ""
        self.diff["before"] = ""
        super(PFSenseOpenVPNOverrideModule, self)._remove()

    def _update(self):
        """make the target pfsense reload"""
        if self.params["state"] == "present":
            return self.pfsense.phpshell(OPENVPN_OVERRIDE_PHP_COMMAND_SET.format(idx=self.idx))
        return self.pfsense.phpshell(
            OPENVPN_OVERRIDE_PHP_COMMAND_DEL.format(
                common_name=php_string(self.diff["before"].get("common_name")), server_list=php_string(self.diff["before"].get("server_list"))
            )
        )

    ##############################
    # Logging
    #
    def _get_obj_name(self):
        """return obj's name"""
        return "'" + self.obj["common_name"] + "'"

    def _log_fields(self, before=None):
        """generate pseudo-CLI command fields parameters to create an obj"""
        values = ""
        if before is None:
            values += self.format_cli_field(self.obj, "common_name")
            values += self.format_cli_field(self.obj, "descr")
        else:
            values += self.format_updated_cli_field(self.obj, before, "descr", add_comma=(values))
        return values
