# -*- coding: utf-8 -*-

# Copyright: (c) 2020-2022, Orion Poplawski <orion@nwra.com>
# Copyright: (c) 2020, Frederic Bor <frederic.bor@wanadoo.fr>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

# The NetBIOS node types of the web GUI ($netbios_nodetypes in guiconfig.inc), stored by number
OPENVPN_NETBIOS_NODE_TYPES = {"none": "0", "b-node": "1", "p-node": "2", "m-node": "4", "h-node": "8"}

# The NetBIOS options, stored only while NetBIOS is enabled
WINS_SERVERS = ["wins_server1", "wins_server2"]
OPENVPN_NETBIOS_SERVERS = WINS_SERVERS + ["nbdd_server1", "nbdd_server2"]
OPENVPN_NETBIOS_FIELDS = ["netbios_ntype", "netbios_scope"] + OPENVPN_NETBIOS_SERVERS

OPENVPN_NETBIOS_ARGUMENT_SPEC = dict(
    netbios_enable=dict(required=False, type="bool"),
    netbios_ntype=dict(required=False, choices=["none", "b-node", "p-node", "m-node", "h-node"]),
    netbios_scope=dict(required=False, type="str"),
    wins_server1=dict(required=False, type="str"),
    wins_server2=dict(required=False, type="str"),
    nbdd_server1=dict(required=False, type="str"),
    nbdd_server2=dict(required=False, type="str"),
)


def validate_netbios(module, pfsense, params):
    """Check NetBIOS dependencies and server addresses."""
    # The web GUI shows the NetBIOS options when NetBIOS is enabled only
    netbios_options = [param for param in OPENVPN_NETBIOS_FIELDS if params[param]]
    if netbios_options and not params["netbios_enable"]:
        module.fail_json(msg="{0} requires netbios_enable.".format(", ".join(netbios_options)))
    for param in OPENVPN_NETBIOS_SERVERS:
        if params[param] and not pfsense.is_ipv4_address(params[param]) and not pfsense.is_ipv6_address(params[param]):
            module.fail_json(msg="{0} must be an IP address.".format(param))


def add_netbios_options(obj, params):
    """Store the numeric node type and paired server addresses used by the web GUI."""
    if not params["netbios_enable"]:
        return
    obj["netbios_ntype"] = OPENVPN_NETBIOS_NODE_TYPES[params["netbios_ntype"] or "none"]
    obj["netbios_scope"] = params["netbios_scope"] or ""
    # Both servers of a list when one is set, as the page does when its checkbox is ticked
    for servers in ("wins_server", "nbdd_server"):
        if params[servers + "1"] or params[servers + "2"]:
            obj[servers + "1"] = params[servers + "1"] or ""
            obj[servers + "2"] = params[servers + "2"] or ""


def netbios_fields_to_remove(params):
    """Return managed fields to remove when missing from the generated configuration."""
    if params["netbios_enable"] is None:
        return WINS_SERVERS if params.get("wins_server_enable") is False else []
    # Older override playbooks could tick the WINS checkbox but could not supply addresses.
    if params["netbios_enable"] and params.get("wins_server_enable") and not any(params[key] for key in WINS_SERVERS):
        return [key for key in OPENVPN_NETBIOS_FIELDS if key not in WINS_SERVERS]
    return OPENVPN_NETBIOS_FIELDS
