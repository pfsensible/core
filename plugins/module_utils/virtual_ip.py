# -*- coding: utf-8 -*-
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from base64 import b64encode
from ipaddress import ip_address, ip_interface
import json

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.core.plugins.module_utils.module_base import PFSenseModuleBase


VIP_ARGUMENT_SPEC = dict(
    address=dict(type="str", required=True),
    descr=dict(type="str"),
    state=dict(type="str", default="present", choices=["present", "absent"]),
)
MODE_ARGUMENT_SPEC = {
    "ipalias": dict(interface=dict(type="str")),
    "carp": dict(
        interface=dict(type="str"),
        vhid=dict(type="int"),
        password=dict(type="str", no_log=True),
        advbase=dict(type="int", default=1),
        advskew=dict(type="int", default=0),
    ),
    "proxyarp": dict(interface=dict(type="str"), noexpand=dict(type="bool")),
    "other": dict(noexpand=dict(type="bool")),
}
MODE_REQUIRED_IF = {
    "ipalias": [["state", "present", ["interface"]]],
    "carp": [["state", "present", ["interface", "vhid"]]],
    "proxyarp": [["state", "present", ["interface"]]],
    "other": [],
}
MODE_SUFFIX = {"ipalias": "alias", "carp": "carp", "proxyarp": "proxy_arp", "other": "other"}
BOUND_MODES = ("ipalias", "carp")
RUNTIME_FIELDS = ("uniqid", "interface", "subnet", "subnet_bits", "vhid", "password", "advbase", "advskew")

APPLY_VIPS_PHP = """
require_once("interfaces.inc");
require_once("pfsense-utils.inc");
$vips = function_exists("config_get_path") ? config_get_path("virtualip/vip", []) : ($config["virtualip"]["vip"] ?? []);
foreach (["ipalias", "carp"] as $mode) {
    foreach ($vip_changes as $change) {
        if (($change["remove"]["mode"] ?? null) === $mode) {
            interface_vip_bring_down($change["remove"]);
        }
    }
}
$enable_vip_carp = false;
foreach ($vip_changes as $change) {
    if ($change["current"] === null || !$change["configure"]) {
        continue;
    }
    $vip = null;
    foreach ($vips as $entry) {
        if (($entry["uniqid"] ?? null) === $change["current"]) {
            $vip = $entry;
            break;
        }
    }
    if ($vip === null) {
        exit(1);
    }
    if ($vip["mode"] === "ipalias") {
        interface_ipalias_configure($vip);
    } elseif ($vip["mode"] === "carp") {
        /* As applyVIP() does: reload the IP Aliases after a VHID change and only enable CARP, without resetting pfsync. */
        $ipalias_reload = isset($change["remove"]["vhid"]) && $change["remove"]["vhid"] !== $vip["vhid"] && does_vip_exist($vip);
        interface_carp_configure($vip, false, $ipalias_reload);
        $enable_vip_carp = true;
    }
}
if ($enable_vip_carp) {
    enable_carp();
}
foreach ($vip_changes as $change) {
    foreach ($change["proxy_interfaces"] as $interface) {
        interface_proxyarp_configure($interface);
    }
}
"""


def vip_apply_cmds(changes):
    encoded = b64encode(json.dumps(changes).encode()).decode()
    return f'$vip_changes = json_decode(base64_decode("{encoded}"), true);\n' + APPLY_VIPS_PHP


def resolve_vip_interface(pfsense, mode, name):
    """Return the stored interface ID and its CARP parent, if stacked."""
    interface = pfsense.parse_interface(name, fail=False, with_virtual=False)
    if mode == "ipalias":
        if name.lower() in ("lo0", "localhost"):
            return "lo0", None
        parent = None
        if name.startswith("_vip"):
            parent = pfsense.find_virtual_ip(name[4:], fields=("uniqid",), modes=("carp",))
        if parent is None:
            fields = ("subnet", "descr") if interface is None else ("subnet",)
            parent = pfsense.find_virtual_ip(name, fields=fields, modes=("carp",))
        if parent is not None and parent.findtext("uniqid"):
            return "_vip" + parent.findtext("uniqid"), parent
    return interface, None


def run_virtual_ip(mode):
    """Run the requested VIP module with its mode-specific options."""
    module = AnsibleModule(
        argument_spec=dict(VIP_ARGUMENT_SPEC, **MODE_ARGUMENT_SPEC[mode]),
        required_if=MODE_REQUIRED_IF[mode],
        supports_check_mode=True,
    )
    vip = PFSenseVirtualIPModule(module, mode)
    vip.run(module.params)
    vip.commit_changes()


class PFSenseVirtualIPModule(PFSenseModuleBase):
    """Manage one mode in the shared pfSense VIP list."""

    def __init__(self, module, mode, pfsense=None):
        super(PFSenseVirtualIPModule, self).__init__(
            module,
            pfsense=pfsense,
            name="pfsense_virtual_ip_" + MODE_SUFFIX[mode],
            root="virtualip",
            create_root=True,
            node="vip",
            key="subnet",
        )
        self.mode = mode
        self.pfsense.virtualip = self.root_elt

    def _params_to_obj(self):
        raw_address = self.params["address"]
        try:
            address = ip_interface(raw_address)
        except ValueError:
            self.module.fail_json(msg="address must be an IPv4 or IPv6 address with an optional prefix length")
        if "%" in raw_address or address.ip.is_unspecified or address.ip.is_multicast:
            self.module.fail_json(msg="address must be a valid unicast VIP address")
        if self.mode == "proxyarp" and address.version != 4:
            self.module.fail_json(msg="Proxy ARP requires an IPv4 address")
        network = self.mode not in BOUND_MODES and address.network.prefixlen < address.max_prefixlen
        if network and address.ip != address.network.network_address:
            self.module.fail_json(msg="address must start at the network boundary for a network VIP")
        if self.mode in BOUND_MODES and self.params["state"] == "present" and "/" not in raw_address:
            self.module.fail_json(msg="address must include a prefix length")

        obj = {"subnet": str(address.ip)}
        if self.params["state"] == "absent":
            return obj

        # As in the web GUI, an IP Alias or CARP VIP cannot use the network or broadcast address of its IPv4 subnet, except on a /31 or /32.
        if self.mode in BOUND_MODES and address.version == 4 and address.network.prefixlen < 31:
            if address.ip == address.network.network_address:
                self.module.fail_json(msg="The network address cannot be used for this VIP")
            if address.ip == address.network.broadcast_address:
                self.module.fail_json(msg="The broadcast address cannot be used for this VIP")

        obj.update(mode=self.mode, type="network" if network else "single", subnet_bits=str(address.network.prefixlen))
        if self.mode != "other":
            obj["interface"] = self._interface(self.params["interface"], address.ip)
        else:
            obj["interface"] = ""
        self._check_address_unused(address.ip)
        self._get_ansible_param(obj, "descr")

        if self.mode == "carp":
            for field, minimum, maximum in (("vhid", 1, 255), ("advbase", 1, 254), ("advskew", 0, 254)):
                value = self.params[field]
                if not minimum <= value <= maximum:
                    self.module.fail_json(msg=f"{field} must be between {minimum} and {maximum}")
                obj[field] = str(value)
            # Without a password, an existing VIP keeps its stored one, as the web GUI does.
            if self.params["password"] is not None:
                if not self.params["password"]:
                    self.module.fail_json(msg="password must be nonempty")
                obj["password"] = self.params["password"]
        if self.params.get("noexpand") is not None:
            if self.params["noexpand"] and (not network or address.version != 4):
                self.module.fail_json(msg="noexpand applies to IPv4 network VIPs")
            if self.params["noexpand"]:
                obj["noexpand"] = ""
        return obj

    def _interface(self, name, address):
        interface, parent = resolve_vip_interface(self.pfsense, self.mode, name)
        if parent is not None:
            if address.version != ip_address(parent.findtext("subnet")).version:
                self.module.fail_json(msg="A stacked IP Alias must use the same IP address family as its CARP VIP")
            return interface
        if self.mode == "ipalias" and interface == "lo0":
            if str(address) in ("127.0.0.1", "::1"):
                self.module.fail_json(msg="address is already assigned as a primary loopback address")
            return interface
        if interface is None:
            self.module.fail_json(msg=f"{name} is not a valid interface")
        if not self.pfsense.is_interface_port(interface):
            self.module.fail_json(msg="interface must be an assigned pfSense interface")
        return interface

    def _check_address_unused(self, address):
        """Reject an address that an interface or a PPPoE server uses, as the web GUI does. _find_target() checks the other VIPs."""

        def matches(value):
            try:
                return ip_address(value) == address
            except ValueError:
                return False

        for entry in self.pfsense.interfaces:
            if matches(entry.findtext("ipaddr")) or matches(entry.findtext("ipaddrv6")):
                self.module.fail_json(msg="address is already assigned as a primary interface address")
        for entry in self.pfsense.root.findall("pppoes/pppoe"):
            if entry.findtext("mode") == "server" and matches(entry.findtext("localip")):
                self.module.fail_json(msg="address is already used as the local address of a PPPoE server")

    def _find_target(self):
        target = None
        present = self.params["state"] == "present"
        for entry in self.elements:
            try:
                subnet = str(ip_address(entry.findtext("subnet")))
            except ValueError:
                continue
            if subnet == self.obj["subnet"]:
                if entry.findtext("mode") != self.mode:
                    if present:
                        self.module.fail_json(msg="address is already configured as a different VIP type")
                    continue
                if target is not None:
                    self.module.fail_json(msg="address matches more than one VIP of this type")
                target = entry
        if present and self.mode == "carp":
            for entry in self.elements:
                if (
                    entry is not target
                    and entry.findtext("mode") == "carp"
                    and entry.findtext("interface") == self.obj["interface"]
                    and entry.findtext("vhid") == self.obj["vhid"]
                ):
                    self.module.fail_json(msg="vhid is already in use on this interface")
        return target

    def _protect_stacked_aliases(self):
        if self.mode == "carp":
            uid = self.target_elt.findtext("uniqid")
            if uid and any(entry.findtext("interface") == "_vip" + uid for entry in self.elements):
                self.module.fail_json(msg="Move or remove the IP Aliases stacked on this CARP VIP first")

    def _copy_and_add_target(self):
        if self.mode == "carp" and "password" not in self.obj:
            self.module.fail_json(msg="password is required to create a CARP VIP")
        self.obj["uniqid"] = self.pfsense.uniqid()
        super(PFSenseVirtualIPModule, self)._copy_and_add_target()

    def _copy_and_update_target(self):
        if any(self.obj.get(field) != self.target_elt.findtext(field) for field in ("interface", "subnet_bits", "vhid")):
            self._protect_stacked_aliases()
        if not self.target_elt.findtext("uniqid"):
            self.obj["uniqid"] = self.pfsense.uniqid()
        return super(PFSenseVirtualIPModule, self)._copy_and_update_target()

    def _get_params_to_remove(self):
        return ["noexpand"] if self.params.get("noexpand") is False else []

    def _pre_remove_target_elt(self):
        self._protect_stacked_aliases()
        super(PFSenseVirtualIPModule, self)._pre_remove_target_elt()

    def _log_fields(self, before=None):
        # Log the operation and address via the base class, without VIP credentials.
        return ""

    def _run_post(self):
        self.apply_change = self._apply_change()
        for side in ("before", "after"):
            self.diff[side] = {key: value for key, value in self.diff[side].items() if key != "password"}

    def _apply_change(self):
        before, after = self.diff["before"], self.diff["after"]
        runtime_changed = any(before.get(field) != after.get(field) for field in RUNTIME_FIELDS)
        remove = None
        if (
            self.mode in BOUND_MODES
            and before
            and (not after or any(before.get(field) != after.get(field) for field in ("interface", "subnet", "subnet_bits", "vhid")))
        ):
            remove = {key: before[key] for key in ("mode", "interface", "subnet", "vhid") if key in before}
            interface = remove.get("interface", "")
            if self.mode == "ipalias" and interface.startswith("_vip"):
                # Resolve through the old CARP entry before an aggregate removes it.
                parent = self.pfsense.find_virtual_ip(interface[4:], fields=("uniqid",), modes=("carp",))
                if parent is not None:
                    remove["interface"] = parent.findtext("interface")
        if not self.result["changed"] or (not remove and not runtime_changed and self.mode != "proxyarp"):
            # Only fields that pfSense does not apply changed, such as the description.
            return None
        proxy_interfaces = {vip.get("interface") or "wan" for vip in (before, after) if vip} if self.mode == "proxyarp" else set()
        return {
            "current": after.get("uniqid"),
            "remove": remove,
            "configure": runtime_changed,
            "proxy_interfaces": sorted(proxy_interfaces),
        }

    def _update(self):
        if self.apply_change is None:
            return 0, "", ""
        cmd = 'require_once("filter.inc");\n' + vip_apply_cmds([self.apply_change]) + "exit(filter_configure() == 0 ? 0 : 1);"
        # Leave stdout out: with pfSense debugging enabled, it echoes the CARP commands with the VIP password.
        code, _stdout, stderr = self.pfsense.phpshell(cmd, debug=False)
        if code != 0:
            self.module.fail_json(msg="VIP configuration was saved, but pfSense could not apply it", changed=True, rc=code, stderr=stderr)
        return code, "", stderr
