# -*- coding: utf-8 -*-

# Copyright: (c) 2018, Frederic Bor <frederic.bor@wanadoo.fr>
# Copyright: (c) 2021-2022, Orion Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type
import re
from base64 import b64encode
from ipaddress import ip_network
from json import dumps

from ansible_collections.pfsensible.core.plugins.module_utils.gateway import GATEWAY_ARGUMENT_SPEC, PFSenseGatewayModule
from ansible_collections.pfsensible.core.plugins.module_utils.module_base import PFSenseModuleBase
from ansible_collections.pfsensible.core.plugins.module_utils.rule import PFSenseRuleModule

IPV6_MODES = {"slaac": "slaac", "dhcp6": "dhcp6", "6rd": "6rd", "6to4": "6to4", "track_interface": "track6"}
DHCP6_FLAGS = {
    "dhcp6_use_ipv4": "dhcp6usev4iface",
    "dhcp6_prefix_only": "dhcp6prefixonly",
    "dhcp6_send_prefix_hint": "dhcp6-ia-pd-send-hint",
    "dhcp6_without_ra": "dhcp6withoutra",
}
IPV6_MODE_FIELDS = {
    "dhcp6": {"dhcp6_prefix_delegation_size": "dhcp6-ia-pd-len", **DHCP6_FLAGS, "dhcp6_vlan_priority": "dhcp6cvpt"},
    "6rd": {"ipv6_6rd_prefix": "prefix-6rd", "ipv6_6rd_border_relay": "gateway-6rd", "ipv6_6rd_ipv4_prefixlen": "prefix-6rd-v4plen"},
    "track_interface": {"ipv6_interface": "track6-interface", "ipv6_prefix_id": "track6-prefix-id"},
}
IPV6_TUNNELS = ("6rd", "6to4")

INTERFACE_ARGUMENT_SPEC = dict(
    state=dict(default="present", choices=["present", "absent"]),
    descr=dict(required=True, type="str"),
    interface=dict(required=False, type="str"),
    interface_descr=dict(required=False, type="str"),
    enable=dict(default=False, type="bool"),
    ipv4_type=dict(default="none", choices=["none", "static", "dhcp", "pppoe"]),
    pppoe_username=dict(type="str"),
    pppoe_password=dict(type="str", no_log=True),
    ipv6_type=dict(default="none", choices=["none", "static", *IPV6_MODES]),
    dhcp6_prefix_delegation_size=dict(type="str", choices=["none"] + [str(length) for length in range(48, 65)]),
    dhcp6_use_ipv4=dict(type="bool"),
    dhcp6_prefix_only=dict(type="bool"),
    dhcp6_send_prefix_hint=dict(type="bool"),
    dhcp6_without_ra=dict(type="bool"),
    dhcp6_vlan_priority=dict(type="str", choices=["none", "bk", "be", "ee", "ca", "vi", "vo", "ic", "nc"]),
    ipv6_6rd_prefix=dict(type="str"),
    ipv6_6rd_border_relay=dict(type="str"),
    ipv6_6rd_ipv4_prefixlen=dict(type="int"),
    ipv6_interface=dict(type="str"),
    ipv6_prefix_id=dict(type="int"),
    mac=dict(required=False, type="str"),
    mtu=dict(required=False, type="int"),
    mss=dict(required=False, type="int"),
    speed_duplex=dict(default="autoselect", required=False, type="str"),
    ipv4_address=dict(required=False, type="str"),
    ipv4_prefixlen=dict(default=24, required=False, type="int"),
    ipv4_gateway=dict(required=False, type="str"),
    ipv4_gateway_address=dict(type="str"),
    ipv6_address=dict(required=False, type="str"),
    ipv6_prefixlen=dict(default=128, required=False, type="int"),
    ipv6_gateway=dict(required=False, type="str"),
    ipv6_gateway_address=dict(type="str"),
    blockpriv=dict(required=False, type="bool"),
    blockbogons=dict(required=False, type="bool"),
    slaacusev4iface=dict(required=False, type="bool"),
)

INTERFACE_REQUIRED_IF = [
    ["state", "present", ["ipv4_type", "ipv6_type"]],
    ["ipv4_type", "static", ["ipv4_address", "ipv4_prefixlen"]],
    ["ipv6_type", "static", ["ipv6_address", "ipv6_prefixlen"]],
    ["ipv6_type", "6rd", ["ipv6_6rd_prefix", "ipv6_6rd_border_relay"]],
    ["ipv6_type", "track_interface", ["ipv6_interface"]],
]

INTERFACE_MUTUALLY_EXCLUSIVE = [["interface", "interface_descr"]]


class PFSenseInterfaceModule(PFSenseModuleBase):
    """module managing pfsense interfaces"""

    @staticmethod
    def get_argument_spec():
        """return argument spec"""
        return INTERFACE_ARGUMENT_SPEC

    ##############################
    # init
    #
    def __init__(self, module, pfsense=None):
        super(PFSenseInterfaceModule, self).__init__(module, pfsense)
        self.name = "pfsense_interface"
        # Override for use with aggregate
        self.argument_spec = INTERFACE_ARGUMENT_SPEC
        self.obj = dict()

        self.root_elt = self.pfsense.interfaces
        self.interface_list = None
        self.setup_interface_cmds = ""
        self.setup_interface_pre_cmds = ""
        self.gateways_changed = False
        self.pppoe_elt = None
        self.pppoe_config = {}
        self.pppoe_changed = False
        self.track6_parents = set()

    ##############################
    # params processing
    #
    def _check_overlaps(self, ipfield, netfield):
        """check new address does not overlaps with one existing"""

        if not self.obj.get(ipfield) or self.obj.get(netfield) is None:
            return

        our_addr = ip_network("{0}/{1}".format(self.obj[ipfield], self.obj[netfield]), strict=False)

        for iface in self.root_elt:
            if iface == self.target_elt:
                continue

            ipaddr_elt = iface.find(ipfield)
            subnet_elt = iface.find(netfield)
            if ipaddr_elt is None or subnet_elt is None or ipaddr_elt.text in ("dhcp", "dhcpv6", "pppoe", None, *IPV6_MODES.values()):
                continue

            other_addr = ip_network("{0}/{1}".format(ipaddr_elt.text, subnet_elt.text), strict=False)
            if our_addr.overlaps(other_addr):
                descr_elt = iface.find("descr")
                if descr_elt is not None and descr_elt.text:
                    ifname = descr_elt.text
                else:
                    ifname = iface.tag
                msg = "IP address {0}/{1} is being used by or overlaps with: {2} ({3}/{4})".format(
                    self.obj[ipfield], self.obj[netfield], ifname, ipaddr_elt.text, subnet_elt.text
                )
                self.module.fail_json(msg=msg)

    def _params_to_obj(self):
        """return an interface dict from module params"""
        params = self.params

        obj = dict()
        self.obj = obj
        self.pppoe_config = {}
        self.pppoe_changed = False
        obj["descr"] = params["descr"]
        if params["state"] == "present":
            obj["if"] = params["interface"]

            for param in ["enable", "blockpriv", "blockbogons"]:
                self._get_ansible_param_bool(obj, param, value="")

            self._get_ansible_param(obj, "mac", fname="spoofmac", force=True)
            # As interfaces.php: pfSense applies a MAC address only with colons, and compares it to the lower case one
            # of the system.
            obj["spoofmac"] = obj["spoofmac"].lower().replace("-", ":")
            self._get_ansible_param(obj, "mtu")
            self._get_ansible_param(obj, "mss")
            self._get_ansible_param(obj, "speed_duplex", fname="media", exclude="autoselect")

            if params["ipv4_type"] == "static":
                self._get_ansible_param(obj, "ipv4_address", fname="ipaddr")
                self._get_ansible_param(obj, "ipv4_prefixlen", fname="subnet")
                self._get_ansible_param(obj, "ipv4_gateway", fname="gateway")
            elif params["ipv4_type"] == "dhcp":
                obj["ipaddr"] = "dhcp"
            elif params["ipv4_type"] == "pppoe":
                obj["ipaddr"] = "pppoe"

            if params["ipv6_type"] == "static":
                self._get_ansible_param(obj, "ipv6_address", fname="ipaddrv6")
                self._get_ansible_param(obj, "ipv6_prefixlen", fname="subnetv6")
                self._get_ansible_param(obj, "ipv6_gateway", fname="gatewayv6")

            if params["ipv6_type"] in IPV6_MODES:
                obj["ipaddrv6"] = IPV6_MODES[params["ipv6_type"]]
            if params["ipv6_type"] == "slaac":
                self._get_ansible_param_bool(obj, "slaacusev4iface", value="")

            # get target interface
            self.target_elt = self._find_matching_interface()
            self._set_ipv6_mode_fields()
            if params["ipv4_type"] == "pppoe":
                self._prepare_pppoe()
            self._check_overlaps("ipaddrv6", "subnetv6")
            self._check_overlaps("ipaddr", "subnet")

        else:
            self.target_elt = self._get_interface_elt_by_display_name(self.obj["descr"])

        return obj

    def _set_ipv6_mode_fields(self):
        mode = self.params["ipv6_type"]
        if mode == "dhcp6":
            self._set_dhcp6_fields()
        elif mode == "track_interface":
            self._set_track6_fields()
        elif mode in IPV6_TUNNELS:
            self._set_tunnel_fields(mode)

    def _set_dhcp6_fields(self):
        # Preserve omitted settings on existing DHCP6 interfaces, including GUI-created ones.
        saved = {}
        if self.target_elt is not None and self.target_elt.findtext("ipaddrv6") == "dhcp6":
            saved = self.pfsense.element_to_dict(self.target_elt)

        field = "dhcp6-ia-pd-len"
        size = self.params.get("dhcp6_prefix_delegation_size")
        if size is not None:
            self.obj[field] = "none" if size == "none" else str(64 - int(size))
        elif not saved or field in saved:
            self.obj[field] = saved.get(field, "none")

        for param, field in DHCP6_FLAGS.items():
            if self.params.get(param) is None and field in saved:
                self.obj[field] = saved[field]
            else:
                self._get_ansible_param_bool(self.obj, param, fname=field, value="")
        if self.params.get("dhcp6_send_prefix_hint") and not self.obj.get("dhcp6-ia-pd-len", "").isdigit():
            self.module.fail_json(msg="dhcp6_send_prefix_hint requires a DHCP6 prefix delegation size.")
        if self.params.get("dhcp6_prefix_delegation_size") == "none":
            self.obj.pop("dhcp6-ia-pd-send-hint", None)

        priority = self.params.get("dhcp6_vlan_priority")
        if priority is None:
            for field in ("dhcp6vlanenable", "dhcp6cvpt"):
                if field in saved:
                    self.obj[field] = saved[field]
        elif priority != "none":
            self.obj.update({"dhcp6vlanenable": "", "dhcp6cvpt": priority})

    def _set_track6_fields(self):
        name = self.params["ipv6_interface"]
        parent_id = self.pfsense.get_interface_by_display_name(name) or name.lower()
        parent = self.pfsense.get_interface_elt(parent_id)
        if parent is None or parent is self.target_elt or name.lower() == self.params["descr"].lower():
            self.module.fail_json(msg="ipv6_interface must refer to another assigned interface.")
        parent_mode = parent.findtext("ipaddrv6")
        if parent_mode not in ("dhcp6", *IPV6_TUNNELS):
            self.module.fail_json(msg="ipv6_interface must use DHCP6, 6rd, or 6to4.")

        prefix_id = self.params.get("ipv6_prefix_id")
        if prefix_id is None:
            prefix_id = 0
        bits = 16
        if parent_mode == "dhcp6":
            delegation = parent.findtext("dhcp6-ia-pd-len", "")
            if delegation.isdecimal():
                bits = min(int(delegation), 16)
        elif parent_mode == "6rd":
            prefix = parent.findtext("prefix-6rd", "")
            if self.pfsense.is_ipv6_network(prefix) and "/" in prefix:
                bits = 64 - ip_network(prefix).prefixlen - (32 - int(parent.findtext("prefix-6rd-v4plen") or 0))
        if not 0 <= prefix_id < 2 ** max(bits, 0):
            self.module.fail_json(msg="ipv6_prefix_id is out of range for the tracked interface's delegated prefix.")

        for other in self.root_elt:
            if other is self.target_elt or other.findtext("ipaddrv6") != "track6":
                continue
            if other.findtext("track6-interface") == parent_id and other.findtext("track6-prefix-id") == str(prefix_id):
                self.module.fail_json(msg="IPv6 prefix ID {0} on {1} is already used by {2}.".format(prefix_id, name, other.findtext("descr") or other.tag))
        self.obj.update({"track6-interface": parent_id, "track6-prefix-id": str(prefix_id)})

    def _set_tunnel_fields(self, mode):
        prefix = None
        if mode == "6rd":
            raw_prefix = self.params["ipv6_6rd_prefix"]
            relay = self.params["ipv6_6rd_border_relay"]
            v4_length = self.params.get("ipv6_6rd_ipv4_prefixlen") or 0
            if "/" not in raw_prefix or not self.pfsense.is_ipv6_network(raw_prefix):
                self.module.fail_json(msg="ipv6_6rd_prefix must be an IPv6 network in CIDR notation.")
            if not self.pfsense.is_ipv4_address(relay):
                self.module.fail_json(msg="ipv6_6rd_border_relay must be an IPv4 address.")
            if not 0 <= v4_length <= 32:
                self.module.fail_json(msg="ipv6_6rd_ipv4_prefixlen must be between 0 and 32.")
            prefix = ip_network(raw_prefix)
            if prefix.prefixlen + 32 - v4_length > 64:
                self.module.fail_json(msg="The 6rd prefix and embedded IPv4 bits must fit in 64 bits.")
            self.obj.update({"prefix-6rd": str(prefix), "gateway-6rd": relay, "prefix-6rd-v4plen": str(v4_length)})

        for other in self.root_elt:
            if other is self.target_elt or other.findtext("ipaddrv6") != mode:
                continue
            if mode == "6to4":
                self.module.fail_json(msg="Only one interface can use 6to4.")
            other_prefix = other.findtext("prefix-6rd")
            if self.pfsense.is_ipv6_network(other_prefix) and ip_network(other_prefix) == prefix:
                self.module.fail_json(msg="Only one interface can use a given 6rd prefix.")

    def _prepare_pppoe(self):
        """Resolve the assigned interface to an existing or new PPPoE link."""
        port = self.obj["if"]
        links = {entry.findtext("if"): entry for entry in self.pfsense.get_elements("ppps/ppp") if entry.findtext("if")}
        current_device = self.target_elt.findtext("if") if self.target_elt is not None else None
        link = links.get(port, links.get(current_device))
        if link is not None and link.findtext("type") != "pppoe":
            if port in links:
                self.module.fail_json(msg="A PPPoE interface requires an Ethernet port, a VLAN, or an existing PPPoE link.")
            link = None

        config = {}
        if link is None:
            used_ids = {int(value) for entry in links.values() if (value := entry.findtext("ptpid", "")).isdigit()}
            used_devices = {entry.findtext("if") for entry in self.root_elt} | links.keys()
            ptpid = 0
            while ptpid in used_ids or "pppoe{0}".format(ptpid) in used_devices:
                ptpid += 1
            config = {"ptpid": str(ptpid), "type": "pppoe", "if": "pppoe{0}".format(ptpid), "ports": port}
        else:
            config["if"] = link.findtext("if")
            if port != config["if"] and port not in link.findtext("ports", "").split(","):
                config["ports"] = port

        for field in ("username", "password"):
            param = "pppoe_" + field
            value = self.params.get(param)
            if value == "" or (value is None and (link is None or not link.findtext(field))):
                self.module.fail_json(msg="Supply a non-empty {0} for the PPPoE link.".format(param))
            if value is not None:
                config[field] = b64encode(value.encode("utf-8")).decode("ascii") if field == "password" else value

        self.obj["if"] = config["if"]
        self.pppoe_elt = link
        self.pppoe_config = config

    def _write_pppoe(self):
        """Stage PPPoE settings and include only managed fields in the diff."""
        if not self.pppoe_config:
            return False

        link = self.pppoe_elt
        fields = ("if", "ports", "username", "password")
        before = {field: link.findtext(field) for field in fields} if link is not None else {}
        if link is None:
            link = self.pfsense.new_element("ppp")
            self.pfsense.get_element("ppps", create_node=True).append(link)

        config = self.pppoe_config.copy()
        password = config.pop("password", None)
        changed = self.pfsense.copy_dict_to_element(config, link)
        password_changed = password is not None and password != before.get("password")
        if password_changed:
            # The generic XML copy helper can log values when debugging is enabled.
            self.pfsense.get_element("password", root_elt=link, create_node=True).text = password

        after = {field: link.findtext(field) for field in fields}
        if before.get("password"):
            before["password"] = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"
        if after["password"]:
            after["password"] = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER (updated)" if password_changed and before else "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"
        if before:
            self.diff["before"]["pppoe"] = before
        self.diff["after"]["pppoe"] = after
        return changed or password_changed

    def _validate_params(self):
        """do some extra checks on input parameters"""

        params = self.params

        # check name
        if re.match("^[a-zA-Z0-9_]+$", params["descr"]) is None:
            self.module.fail_json(msg='The name of the interface may only consist of the characters "a-z, A-Z, 0-9 and _"')

        if params["state"] == "present":
            if params["ipv4_type"] != "pppoe" and any(params.get(field) is not None for field in ("pppoe_username", "pppoe_password")):
                self.module.fail_json(msg="pppoe_username and pppoe_password require ipv4_type=pppoe.")

            for mode, fields in IPV6_MODE_FIELDS.items():
                if params["ipv6_type"] != mode:
                    for param in fields:
                        if params.get(param) is not None:
                            self.module.fail_json(msg="{0} requires ipv6_type={1}.".format(param, mode))

            for family in ("ipv4", "ipv6"):
                if params.get(family + "_gateway_address") is not None:
                    if not params.get(family + "_gateway") or params[family + "_type"] != "static":
                        self.module.fail_json(msg="{0}_gateway_address requires {0}_gateway and {0}_type=static.".format(family))

            if params.get("mac") and re.match("^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$", params["mac"]) is None:
                self.module.fail_json(msg="MAC address must be in the following format: xx:xx:xx:xx:xx:xx (or blank).")

            # todo can't change mac address on vlan interface

            if params.get("ipv4_prefixlen") is not None and params["ipv4_prefixlen"] < 1 or params["ipv4_prefixlen"] > 32:
                self.module.fail_json(msg="ipv4_prefixlen must be between 1 and 32.")

            if params.get("ipv6_prefixlen") is not None and params["ipv6_prefixlen"] < 1 or params["ipv6_prefixlen"] > 128:
                self.module.fail_json(msg="ipv6_prefixlen must be between 1 and 128.")

            # The range of interfaces.php.
            if params.get("mss") is not None and (params["mss"] < 576 or params["mss"] > 65535):
                self.module.fail_json(msg="mss must be between 576 and 65535.")

            # The aggregate stages all VLANs before validating interfaces.
            if self.interface_list is None:
                self.interface_list = self._get_interface_list()
            interfaces = self.interface_list
            if params.get("interface") is not None:
                if params["interface"] not in interfaces.keys():
                    self.module.fail_json(
                        msg="{0} can't be assigned. Interface may only be one the following: {1}".format(params["interface"], list(interfaces.keys()))
                    )
            elif params.get("interface_descr") is not None:
                for interface, attributes in interfaces.items():
                    if "descr" in attributes and attributes["descr"] == params["interface_descr"]:
                        if params.get("interface") is not None:
                            self.module.fail_json(msg='Multiple interfaces found for "{0}"'.format(params["interface_descr"]))
                        else:
                            params["interface"] = interface
                if params.get("interface") is None:
                    self.module.fail_json(msg='No interface found for "{0}"'.format(params["interface_descr"]))
            else:
                self.module.fail_json(msg="one of the following is required: interface, interface_descr")

            if params.get("mtu") is not None:
                # interfaces.php allows a smaller range on a GIF tunnel.
                (min_mtu, max_mtu) = (1280, 8192) if (params["interface"] or "").startswith("gif") else (576, 9000)
                if params["mtu"] < min_mtu or params["mtu"] > max_mtu:
                    self.module.fail_json(msg="mtu must be between {0} and {1}.".format(min_mtu, max_mtu))

            speed_duplex = params.get("speed_duplex")
            if speed_duplex and speed_duplex != "autoselect":
                media_modes = set(self._get_media_mode(params["interface"]))
                if speed_duplex not in media_modes:
                    media_modes.add("autoselect")
                    self.module.fail_json(msg="For this interface, media mode may only be one the following: {0}".format(media_modes))

            if params["ipv4_type"] == "static":
                if params.get("ipv4_address") and not self.pfsense.is_ipv4_address(params["ipv4_address"]):
                    self.module.fail_json(msg="{0} is not a valid IPv4 address".format(params["ipv4_address"]))

            if params["ipv6_type"] == "static":
                if params.get("ipv6_address") and not self.pfsense.is_ipv6_address(params["ipv6_address"]):
                    self.module.fail_json(msg="{0} is not a valid IPv6 address".format(params["ipv6_address"]))

    ##############################
    # XML processing
    #
    def _copy_and_add_target(self):
        """create the XML target_elt"""
        self.pfsense.copy_dict_to_element(self.obj, self.target_elt)
        self.diff["after"] = self.obj.copy()
        self._write_pppoe()
        self.setup_interface_cmds += "interface_configure('{0}', true);\n".format(self.target_elt.tag)
        self._queue_track6_refresh(self.obj)
        self.result["ifname"] = self.target_elt.tag

    def _copy_and_update_target(self):
        """update the XML target_elt"""
        (before, changed) = super(PFSenseInterfaceModule, self)._copy_and_update_target()
        self.pppoe_changed = self._write_pppoe()
        changed = changed or self.pppoe_changed

        if changed:
            pppoe_transition = "pppoe" in (before.get("ipaddr"), self.obj.get("ipaddr")) and (
                before.get("ipaddr") != self.obj.get("ipaddr") or before.get("if") != self.obj["if"]
            )
            old_v6, new_v6 = before.get("ipaddrv6"), self.obj.get("ipaddrv6")
            new_modes = ("dhcp6", "track6", *IPV6_TUNNELS)
            ipv6_transition = old_v6 != new_v6 and (old_v6 in new_modes or new_v6 in new_modes)
            if pppoe_transition or ipv6_transition:
                self._queue_previous_interface_teardown(before)
            else:
                destroy = "true" if self.pppoe_changed or not self.params["enable"] else "false"
                self.setup_interface_cmds += "interface_bring_down('{0}', {1});\n".format(self.target_elt.tag, destroy)
            if self.params["enable"]:
                self.setup_interface_cmds += "interface_configure('{0}', true);\n".format(self.target_elt.tag)

            self._queue_track6_refresh(before)
            self._queue_track6_refresh(self.obj)

        self.result["ifname"] = self.target_elt.tag
        return (before, changed)

    def _queue_track6_refresh(self, config):
        if config.get("ipaddrv6") == "track6" and "enable" in config and config.get("track6-interface"):
            self.track6_parents.add(config["track6-interface"])

    def _queue_previous_interface_teardown(self, before):
        """Tear down the previous device after the new configuration is saved."""
        # Use the same prior-config argument as the pfSense interfaces page.
        # Keep only fields used by teardown so the apply script carries no credentials.
        device = before["if"]
        protocol = before.get("ipaddr")
        was_ppp = protocol in ("ppp", "pppoe", "pptp", "l2tp")
        old_config = {
            "ifcfg": {key: before[key] for key in ("if", "ipaddr", "ipaddrv6", "dhcp6usev4iface", "slaacusev4iface") if key in before},
            "ppps": [{"if": device, "type": protocol}] if was_ppp else [],
        }
        old_config["ifcfg"]["realif"] = device
        encoded = b64encode(dumps(old_config).encode("ascii")).decode("ascii")
        self.setup_interface_cmds += "interface_bring_down('{0}', {1}, json_decode(base64_decode('{2}'), true));\n".format(
            self.target_elt.tag, "true" if was_ppp or not self.params["enable"] else "false", encoded
        )

    def _create_target(self):
        """create the XML target_elt"""
        # wan can't be deleted, so the first interface we can create is lan
        if self.pfsense.get_interface_elt("lan") is None:
            interface_elt = self.pfsense.new_element("lan")
            self.root_elt.insert(1, interface_elt)
            return interface_elt

        # lan is used, so we must create an optX interface
        i = 1
        while True:
            interface = "opt{0}".format(i)
            if self.pfsense.get_interface_elt(interface) is None:
                interface_elt = self.pfsense.new_element(interface)
                # i + 1 = i + (lan and wan) - 1
                self.root_elt.insert(i + 1, interface_elt)
                return interface_elt
            i = i + 1

    def _get_interface_elt_by_port_and_display_name(self, interface_port, name):
        """return pfsense interface_elt"""
        for iface in self.root_elt:
            descr_elt = iface.find("descr")
            if descr_elt is None:
                continue
            if iface.find("if").text.strip() == interface_port and descr_elt.text.strip().lower() == name.lower():
                return iface
        return None

    def _get_interface_elt_by_display_name(self, name):
        """return pfsense interface by name"""
        for iface in self.root_elt:
            descr_elt = iface.find("descr")
            if descr_elt is None:
                continue
            if descr_elt.text.strip().lower() == name.lower():
                return iface
        return None

    def _get_interface_display_name_by_port(self, interface_port):
        """return pfsense interface physical name"""
        for iface in self.root_elt:
            if iface.find("if").text.strip() == interface_port:
                descr_elt = iface.find("descr")
                if descr_elt is not None:
                    return descr_elt.text.strip()
                return iface.tag

        return None

    def _get_interface_elt_by_port(self, interface_port):
        """find pfsense interface by port name"""
        for iface in self.root_elt:
            if iface.find("if").text.strip() == interface_port:
                return iface
        return None

    def _find_matching_interface(self):
        """return target interface"""

        # we first try to find an interface having same port and display name
        interface_elt = self._get_interface_elt_by_port_and_display_name(self.obj["if"], self.obj["descr"])
        if interface_elt is not None:
            return interface_elt

        # we then try to find an existing interface with the same display name
        interface_elt = self._get_interface_elt_by_display_name(self.obj["descr"])
        if interface_elt is not None:
            # we check the target port can be used
            used_by = self._get_interface_display_name_by_port(self.obj["if"])
            if used_by is not None:
                self.module.fail_json(msg="Port {0} is already in use on interface {1}".format(self.obj["if"], used_by))
            return interface_elt

        # last, we  try to find an existing interface with the port (interface will be renamed)
        return self._get_interface_elt_by_port(self.obj["if"])

    def _find_target(self):
        """find the XML target_elt"""
        return self.target_elt

    def _get_params_to_remove(self):
        """returns the list of params to remove if they are not set"""
        params = [
            "mtu",
            "mss",
            "gateway",
            "enable",
            "mac",
            "media",
            "ipaddr",
            "subnet",
            "ipaddrv6",
            "subnetv6",
            "gatewayv6",
            "blockpriv",
            "blockbogons",
            "dhcp6vlanenable",
        ]
        for fields in IPV6_MODE_FIELDS.values():
            params.extend(fields.values())
        if self.params["ipv6_type"] != "slaac" or self.params.get("slaacusev4iface") is False:
            params.append("slaacusev4iface")
        return params

    def _pre_remove_target_elt(self):
        """processing before removing elt"""
        super(PFSenseInterfaceModule, self)._pre_remove_target_elt()
        self.obj["if"] = self.target_elt.find("if").text
        self._queue_track6_refresh(self.pfsense.element_to_dict(self.target_elt))

        ifname = self.target_elt.tag
        if self.pfsense.ifgroups is not None:
            for ifgroup_elt in self.pfsense.ifgroups.findall("ifgroupentry"):
                if ifgroup_elt.find("members") is not None:
                    members = ifgroup_elt.find("members").text.split()
                    if ifname in members:
                        self.module.fail_json(
                            msg="The interface is part of the group {0}. Please remove it from the group first.".format(ifgroup_elt.find("ifname").text)
                        )

        self._remove_all_separators(ifname)
        self._remove_all_rules(ifname)

        self.setup_interface_pre_cmds += "interface_bring_down('{0}');\n".format(ifname)
        self.result["ifname"] = ifname

    def _remove_all_rules(self, interface):
        """delete all interface rules"""

        # we use the pfsense_rule module to delete the rules since, at least for floating rules,
        # it implies to recalculate separators positions
        # if we have to just remove the deleted interface of a floating rule we do it ourselves
        todel = []
        for rule_elt in self.pfsense.rules:
            if rule_elt.find("floating") is not None:
                interfaces = rule_elt.find("interface").text.split(",")
                old_ifs = ",".join([self.pfsense.get_interface_display_name(old_interface) for old_interface in interfaces])
                if interface in interfaces:
                    if len(interfaces) > 1:
                        interfaces.remove(interface)
                        new_ifs = ",".join([self.pfsense.get_interface_display_name(new_interface) for new_interface in interfaces])
                        rule_elt.find("interface").text = ",".join(interfaces)
                        cmd = "update rule '{0}' on 'floating({1})' set interface='{2}'".format(rule_elt.find("descr").text, old_ifs, new_ifs)
                        self.result["commands"].append(cmd)
                        continue
                    todel.append(rule_elt)
                else:
                    continue
            else:
                iface = rule_elt.find("interface")
                if iface is not None and iface.text == interface:
                    todel.append(rule_elt)

        if todel:
            pfsense_rules = PFSenseRuleModule(self.module, self.pfsense)
            for rule_elt in todel:
                params = {}
                params["state"] = "absent"
                params["name"] = rule_elt.find("descr").text
                params["interface"] = rule_elt.find("interface").text
                if rule_elt.find("floating") is not None:
                    params["floating"] = True
                pfsense_rules.run(params)
            if pfsense_rules.result["commands"]:
                self.result["commands"].extend(pfsense_rules.result["commands"])

    def _remove_all_separators(self, interface):
        """delete all interface separators"""
        todel = []
        separators = self.pfsense.rules.find("separator") or []
        for interface_elt in separators:
            if interface_elt.tag != interface:
                continue
            for separator_elt in interface_elt:
                todel.append(separator_elt)
            for separator_elt in todel:
                cmd = "delete rule_separator '{0}', interface='{1}'".format(separator_elt.find("text").text, interface)
                self.result["commands"].append(cmd)
                interface_elt.remove(separator_elt)
            separators.remove(interface_elt)
            break

    ##############################
    # run
    #
    def _run_post(self):
        """Resolve gateways against the interface configuration staged for this task."""
        if self.params["state"] != "present":
            return

        for field, family, protocol in (("gateway", "ipv4", "inet"), ("gatewayv6", "ipv6", "inet6")):
            name = self.obj.get(field)
            if not name:
                continue

            address = self.params.get(family + "_gateway_address")
            if address is None:
                if self.pfsense.find_gateway_elt(name, self.target_elt.tag, protocol) is None:
                    self.module.fail_json(msg="Gateway {0} does not exist on {1}".format(name, self.obj["descr"]))
                continue

            gateway = PFSenseGatewayModule(self.module, self.pfsense, interface_elt=self.target_elt)
            params = {key: spec.get("default") for key, spec in GATEWAY_ARGUMENT_SPEC.items()}
            params.update(name=name, interface=self.obj["descr"], ipprotocol=protocol, gateway=address)
            gateway.run(params)
            if gateway.result["changed"]:
                self.gateways_changed = True
                self.result["changed"] = True
                self.result["commands"].extend(gateway.result["commands"])
                if not self.change_descr:
                    self.change_descr = gateway.change_descr

    def _get_interface_list(self):
        # The configuration is read through config_get_path() when pfSense has it: pfSense Plus can serve its configuration
        # from a controller (Netgate Nexus), and then leaves $config unset.
        interfaces = (
            self.pfsense.php(
                "require_once('/etc/inc/interfaces.inc');"
                "$cfg = function_exists('config_get_path') ? config_get_path('', []) : $config;"
                "$portlist = get_interface_list();"
                ""
                "/* add wireless clone interfaces */"
                "if (is_array($cfg['wireless']) && is_array($cfg['wireless']['clone']) && count($cfg['wireless']['clone']))"
                "    foreach ($cfg['wireless']['clone'] as $clone)  $portlist[$clone['cloneif']] = $clone;"
                ""
                "/* add VLAN interfaces */"
                "if (is_array($cfg['vlans']) && is_array($cfg['vlans']['vlan']) && count($cfg['vlans']['vlan']))"
                "    foreach ($cfg['vlans']['vlan'] as $vlan)  $portlist[$vlan['vlanif']] = $vlan;"
                ""
                "/* add Bridge interfaces */"
                "if (is_array($cfg['bridges']) && is_array($cfg['bridges']['bridged']) && count($cfg['bridges']['bridged']))"
                "    foreach ($cfg['bridges']['bridged'] as $bridge) $portlist[$bridge['bridgeif']] = $bridge;"
                ""
                "/* add GIF interfaces */"
                "if (is_array($cfg['gifs']) && is_array($cfg['gifs']['gif']) && count($cfg['gifs']['gif']))"
                "    foreach ($cfg['gifs']['gif'] as $gif) $portlist[$gif['gifif']] = $gif;"
                ""
                "/* add GRE interfaces */"
                "if (is_array($cfg['gres']) && is_array($cfg['gres']['gre']) && count($cfg['gres']['gre']))"
                "    foreach ($cfg['gres']['gre'] as $gre) $portlist[$gre['greif']] = $gre;"
                ""
                "/* add LAGG interfaces */"
                "if (is_array($cfg['laggs']) && is_array($cfg['laggs']['lagg']) && count($cfg['laggs']['lagg']))"
                "    foreach ($cfg['laggs']['lagg'] as $lagg) {"
                "        $portlist[$lagg['laggif']] = $lagg;"
                "        /* LAGG members cannot be assigned */"
                "        $lagifs = explode(',', $lagg['members']);"
                "        foreach ($lagifs as $lagif)"
                "            if (isset($portlist[$lagif])) unset($portlist[$lagif]);"
                "    }"
                ""
                "/* add QinQ interfaces */"
                "if (is_array($cfg['qinqs']) && is_array($cfg['qinqs']['qinqentry']) && count($cfg['qinqs']['qinqentry']))"
                "    foreach ($cfg['qinqs']['qinqentry'] as $qinq) {"
                "        $portlist[\"{$qinq['vlanif']}\"] = $qinq;"
                "        /* QinQ members */"
                "        $qinqifs = explode(' ', $qinq['members']);"
                "        foreach ($qinqifs as $qinqif) $portlist[\"{$qinq['vlanif']}.{$qinqif}\"] = $qinqif;"
                "    }"
                ""
                "/* add PPP interfaces */"
                "if (is_array($cfg['ppps']) && is_array($cfg['ppps']['ppp']) && count($cfg['ppps']['ppp']))"
                "    foreach ($cfg['ppps']['ppp'] as $ppp) $portlist[$ppp['if']] = array_intersect_key($ppp, array('descr' => true));"
                ""
                "if (is_array($cfg['openvpn'])) {"
                "    if (is_array($cfg['openvpn']['openvpn-server']))"
                "        foreach ($cfg['openvpn']['openvpn-server'] as $s) $portlist[\"ovpns{$s['vpnid']}\"] = $s;"
                "    if (is_array($cfg['openvpn']['openvpn-client']))"
                "        foreach ($cfg['openvpn']['openvpn-client'] as $c)  $portlist[\"ovpnc{$c['vpnid']}\"] = $c;"
                "}"
                ""
                "$ipsec_descrs = interface_ipsec_vti_list_all();"
                "foreach ($ipsec_descrs as $ifname => $ifdescr) $portlist[$ifname] = array('descr' => $ifdescr);"
                ""
                "echo json_encode($portlist, JSON_PRETTY_PRINT);"
            )
            or {}
        )

        # Aggregate VLAN additions are staged in XML and applied before interface setup.
        for vlan in self.pfsense.get_elements("vlans/vlan"):
            vlanif = vlan.findtext("vlanif")
            if vlanif:
                interfaces.setdefault(vlanif, self.pfsense.element_to_dict(vlan))
        for link in self.pfsense.get_elements("ppps/ppp"):
            if link.findtext("if"):
                interfaces.setdefault(link.findtext("if"), {"descr": link.findtext("descr")})
        return interfaces

    def _get_media_mode(self, interface):
        """Find all possible media options for the interface"""
        return self.pfsense.php(
            "$mediaopts_list = array();\n"
            'exec("/sbin/ifconfig -m ' + interface + " | grep 'media '\", $mediaopts);\n"
            "foreach ($mediaopts as $mediaopt) {\n"
            '        preg_match("/media (.*)/", $mediaopt, $matches);\n'
            '        if (preg_match("/(.*) mediaopt (.*)/", $matches[1], $matches1)) {\n'
            '                // there is media + mediaopt like "media 1000baseT mediaopt full-duplex"\n'
            '                array_push($mediaopts_list, $matches1[1] . " " . $matches1[2]);\n'
            "        } else {\n"
            '                // there is only media like "media 1000baseT"\n'
            "                array_push($mediaopts_list, $matches[1]);\n"
            "        }\n"
            "}\n"
            "echo json_encode($mediaopts_list);"
        )

    def get_pre_update_cmds(self):
        """build and return php commands to setup interfaces before changing config"""
        cmd = 'require_once("filter.inc");\n'
        cmd += 'require_once("interfaces.inc");\n'

        if self.setup_interface_pre_cmds != "":
            cmd += self.setup_interface_pre_cmds

        return cmd

    def get_update_cmds(self):
        """build and return php commands to setup interfaces"""
        cmd = 'require_once("filter.inc");\n'
        cmd += 'require_once("interfaces.inc");\n'
        cmd += 'require_once("services.inc");\n'
        cmd += 'require_once("gwlb.inc");\n'
        cmd += 'require_once("rrd.inc");\n'
        cmd += 'require_once("shaper.inc");\n'

        if self.setup_interface_cmds != "":
            cmd += self.setup_interface_cmds

        # Regenerate DHCPv6 configuration after configuring tracked ports.
        # Older pfSense releases ran a separate client for each upstream interface.
        for parent in self.root_elt:
            if parent.tag in self.track6_parents and parent.findtext("ipaddrv6") == "dhcp6" and parent.find("enable") is not None:
                cmd += (
                    "$track_parent = function_exists('config_get_path') ? config_get_path('interfaces/{0}', []) : $config['interfaces']['{0}'];\n"
                    "if (interface_dhcpv6_configure('{0}', $track_parent) === 0) reset_dhcp6client_process(get_real_interface('{0}', 'inet6'));\n"
                ).format(parent.tag)

        cmd += "services_snmpd_configure();\n"
        if not self.gateways_changed:
            cmd += "setup_gateways_monitor();\n"
        cmd += "clear_subsystem_dirty('interfaces');\n"
        if self.gateways_changed:
            cmd += PFSenseGatewayModule.get_update_cmds()
        else:
            cmd += "filter_configure();\n"
        cmd += "enable_rrd_graphing();\n"
        if not self.gateways_changed:
            cmd += "if (is_subsystem_dirty('staticroutes') && (system_routing_configure() == 0)) clear_subsystem_dirty('staticroutes');\n"
        return cmd

    def _pre_update(self):
        """tasks to run before making config changes"""
        return self.pfsense.phpshell(self.get_pre_update_cmds())

    def _update(self):
        """make the target pfsense reload interfaces"""
        return self.pfsense.phpshell(self.get_update_cmds())

    ##############################
    # Logging
    #
    def _get_obj_name(self):
        """return obj's name"""
        return "'{0}'".format(self.obj["descr"])

    def _log_fields(self, before=None):
        """generate pseudo-CLI command fields parameters to create an obj"""
        values = ""
        if before is None:
            values += self.format_cli_field(self.obj, "if", fname="port")
            values += self.format_cli_field(self.obj, "enable", fvalue=self.fvalue_bool)
            values += self.format_cli_field(self.params, "ipv4_type", default="none")
            if self.obj.get("ipaddr") != "pppoe":
                values += self.format_cli_field(self.obj, "ipaddr", fname="ipv4_address")
            values += self.format_cli_field(self.obj, "subnet", fname="ipv4_prefixlen")
            values += self.format_cli_field(self.obj, "gateway", fname="ipv4_gateway")
            values += self.format_cli_field(self.params, "ipv6_type", default="none")
            if self.params["ipv6_type"] == "static":
                values += self.format_cli_field(self.obj, "ipaddrv6", fname="ipv6_address")
            values += self.format_cli_field(self.obj, "subnetv6", fname="ipv6_prefixlen")
            values += self.format_cli_field(self.obj, "gatewayv6", fname="ipv6_gateway")
            values += self.format_cli_field(self.obj, "spoofmac", fname="mac", default="")
            values += self.format_cli_field(self.obj, "mtu")
            values += self.format_cli_field(self.obj, "mss")
            values += self.format_cli_field(self.obj, "blockpriv", fvalue=self.fvalue_bool)
            values += self.format_cli_field(self.obj, "blockbogons", fvalue=self.fvalue_bool)
            values += self.format_cli_field(self.params, "speed_duplex", fname="speed_duplex", default="autoselect")
        else:
            # todo: - detect before ipv4_type for proper logging
            values += self.format_updated_cli_field(self.obj, before, "descr", add_comma=(values), fname="interface")
            values += self.format_updated_cli_field(self.obj, before, "if", add_comma=(values), fname="port")
            values += self.format_updated_cli_field(self.obj, before, "enable", add_comma=(values), fvalue=self.fvalue_bool)
            values += self.format_updated_cli_field(self.obj, before, "ipv4_type", add_comma=(values), log_none="True")
            if self.obj.get("ipaddr") == "pppoe":
                if before.get("ipaddr") != "pppoe":
                    values += (", " if values else "") + "ipv4_type='pppoe'"
            else:
                values += self.format_updated_cli_field(self.obj, before, "ipaddr", add_comma=(values), fname="ipv4_address")
            values += self.format_updated_cli_field(self.obj, before, "subnet", add_comma=(values), fname="ipv4_prefixlen")
            values += self.format_updated_cli_field(self.obj, before, "gateway", add_comma=(values), fname="ipv4_gateway")
            if self.obj.get("ipaddrv6") == "slaac" and before.get("ipaddrv6") != "slaac":
                res = "ipv6_type=slaac"
                if values:
                    values += ", " + res
                else:
                    values += res
            elif self.obj.get("ipaddrv6") in IPV6_MODES.values():
                if self.obj.get("ipaddrv6") != before.get("ipaddrv6"):
                    values += (", " if values else "") + "ipv6_type='{0}'".format(self.params["ipv6_type"])
            else:
                values += self.format_updated_cli_field(self.obj, before, "ipv6_type", add_comma=(values), log_none="True")
                values += self.format_updated_cli_field(self.obj, before, "ipaddrv6", add_comma=(values), fname="ipv6_address")
            values += self.format_updated_cli_field(self.obj, before, "subnetv6", add_comma=(values), fname="ipv6_prefixlen")
            values += self.format_updated_cli_field(self.obj, before, "gatewayv6", add_comma=(values), fname="ipv6_gateway")
            values += self.format_updated_cli_field(self.obj, before, "spoofmac", add_comma=(values), fname="mac")
            values += self.format_updated_cli_field(self.obj, before, "mtu", add_comma=(values))
            values += self.format_updated_cli_field(self.obj, before, "mss", add_comma=(values))
            values += self.format_updated_cli_field(self.obj, before, "media", add_comma=(values), fname="speed_duplex")
            values += self.format_updated_cli_field(self.obj, before, "blockpriv", add_comma=(values), fvalue=self.fvalue_bool)
            values += self.format_updated_cli_field(self.obj, before, "blockbogons", add_comma=(values), fvalue=self.fvalue_bool)
            if self.pppoe_changed:
                values += (", " if values else "") + "pppoe_settings=updated"
        for name, field in IPV6_MODE_FIELDS.get(self.params["ipv6_type"], {}).items():
            kwargs = dict(fname=name, add_comma=before is None or bool(values))
            if name in DHCP6_FLAGS:
                kwargs["fvalue"] = self.fvalue_bool
            elif name == "dhcp6_prefix_delegation_size":
                kwargs["fvalue"] = lambda value: str(64 - int(value)) if value.isdecimal() else value
            elif name == "ipv6_interface":
                kwargs["fvalue"] = self.pfsense.get_interface_display_name
            if before is None:
                values += self.format_cli_field(self.obj, field, **kwargs)
            else:
                values += self.format_updated_cli_field(self.obj, before, field, **kwargs)
        return values

    def _log_update(self, before):
        """generate pseudo-CLI command to update an interface"""
        log = "update {0} '{1}'".format(
            self._get_module_name(True),
            # pfSense doesn't enforce a descr on an interface, especially on
            # first-run so fallback to interface specifier if not known
            before.get("descr", before["if"]),
        )
        values = self._log_fields(before)
        self.result["commands"].append(log + " set " + values)
