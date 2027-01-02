# -*- coding: utf-8 -*-

# Copyright: (c) 2019, Frederic Bor <frederic.bor@wanadoo.fr>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from ansible_collections.pfsensible.core.plugins.module_utils.module_base import PFSenseModuleBase
from string import hexdigits
from hashlib import md5
import re

NAT_OUTBOUND_ARGUMENT_SPEC = dict(
    descr=dict(required=True, type="str"),
    state=dict(default="present", choices=["present", "absent"]),
    disabled=dict(default=False, required=False, type="bool"),
    nonat=dict(default=False, required=False, type="bool"),
    interface=dict(required=False, type="str"),
    ipprotocol=dict(required=False, default="inet46", choices=["inet", "inet46", "inet6"]),
    protocol=dict(default="any", required=False, choices=["any", "tcp", "udp", "tcp/udp", "icmp", "esp", "ah", "gre", "ipv6", "igmp", "carp", "pfsync"]),
    source=dict(required=False, type="str"),
    destination=dict(required=False, type="str"),
    invert=dict(default=False, required=False, type="bool"),
    address=dict(required=False, type="str"),
    poolopts=dict(
        default="", required=False, choices=["", "round-robin", "round-robin sticky-address", "random", "random sticky-address", "source-hash", "bitmask"]
    ),
    source_hash_key=dict(default="", type="str", no_log=True),
    staticnatport=dict(default=False, required=False, type="bool"),
    nosync=dict(default=False, required=False, type="bool"),
    after=dict(required=False, type="str"),
    before=dict(required=False, type="str"),
)

NAT_OUTBOUND_MUTUALLY_EXCLUSIVE = [
    ("after", "before"),
]

NAT_OUTBOUND_REQUIRED_IF = [["state", "present", ["interface", "source", "destination"]]]

# Booleans that map to different values
NAT_OUTBOUND_BOOL_VALUES = dict(
    disabled=(None, ""),
    staticnatport=(None, ""),
    nonat=(None, ""),
    nosync=(None, ""),
)


def p2o_after(self, name, params, obj):
    self.after = params[name]


def p2o_before(self, name, params, obj):
    self.before = params[name]


def p2o_ipprotocol(self, name, params, obj):
    # IPv4+6 is marked by the absense of an ipprotocol element
    if params[name] != "inet46":
        obj[name] = params[name]


def p2o_protocol(self, name, params, obj):
    # 'any' is marked by the absense of a protocol element
    if params[name] != "any":
        obj[name] = params[name]


def p2o_source_hash_key(self, name, params, obj):
    key = params[name]
    obj[name] = "0x" + md5(key.encode("utf-8")).hexdigest() if key and not key.startswith("0x") else key


NAT_OUTBOUND_ARG_ROUTE = dict(
    after=dict(parse=p2o_after),
    before=dict(parse=p2o_before),
    ipprotocol=dict(parse=p2o_ipprotocol),
    protocol=dict(parse=p2o_protocol),
    source_hash_key=dict(parse=p2o_source_hash_key),
)


class PFSenseNatOutboundModule(PFSenseModuleBase):
    """module managing pfsense NAT rules"""

    @staticmethod
    def get_argument_spec():
        """return argument spec"""
        return NAT_OUTBOUND_ARGUMENT_SPEC

    ##############################
    # init
    #
    def __init__(self, module, pfsense=None):
        super(PFSenseNatOutboundModule, self).__init__(
            module,
            pfsense,
            name="pfsense_nat_outbound",
            root="nat/outbound",
            create_root=True,
            node="rule",
            arg_route={
                **NAT_OUTBOUND_ARG_ROUTE,
                "source": {"parse": PFSenseNatOutboundModule._parse_address},
                "destination": {"parse": PFSenseNatOutboundModule._parse_address},
            },
            bool_values=NAT_OUTBOUND_BOOL_VALUES,
        )
        # Override for use with aggregate
        self.argument_spec = NAT_OUTBOUND_ARGUMENT_SPEC

        self.after = None
        self.before = None
        self.position_changed = False

    ##############################
    # params processing
    #
    def _params_to_obj(self):
        """Include the translation fields even when the address is omitted."""
        obj = super(PFSenseNatOutboundModule, self)._params_to_obj()
        if self.params["state"] == "present":
            self._parse_translated_address(obj)
        return obj

    def _split_address(self, value):
        """Keep IPv6 literals intact and accept a port after a bracketed literal."""
        if self.pfsense.is_ipv6_network(value, strict=False):
            return [value]
        bracketed = re.fullmatch(r"\[([^\[\]]+)\]:([^:]+)", value)
        if bracketed and self.pfsense.is_ipv6_network(bracketed[1], strict=False):
            return list(bracketed.groups())
        return value.split(":")

    def _parse_address(self, field, params, obj):
        """Convert a source or destination match and its optional port."""
        param = params[field]
        is_source = field == "source"
        invert = not is_source and params["invert"]
        if not param:
            if invert:
                self.module.fail_json(msg="Cannot invert an empty destination.")
            obj[field] = param
            return

        addr = self._split_address(param)
        if len(addr) > 3:
            self.module.fail_json(msg="Cannot parse address %s" % (param))

        address = addr[0]
        ipprotocol = params["ipprotocol"]

        ret = dict()

        if address == "NET":
            interface = addr[1] if len(addr) > 1 else None
            ports = addr[2] if len(addr) > 2 else None
            if interface is None or interface == "":
                self.module.fail_json(msg="Cannot parse address %s" % (param))

            ret["network"] = self.pfsense.parse_interface(interface)
        else:
            ports = addr[1] if len(addr) > 1 else None
            if address == "any":
                if is_source:
                    ret["network"] = "any"
                else:
                    ret["any"] = ""
            # rule with this firewall
            elif is_source and address == "(self)":
                ret["network"] = "(self)"
            elif ipprotocol != "inet6" and self.pfsense.is_ipv4_address(address):
                ret["network"] = address + "/32"
                self.module.warn("Specifying an address without a CIDR prefix is depracated.  Please add /32 if you want a single host address")
            elif ipprotocol != "inet" and self.pfsense.is_ipv6_address(address):
                ret["network"] = address + "/128"
                self.module.warn("Specifying an address without a CIDR prefix is depracated.  Please add /128 if you want a single host address")
            elif ipprotocol != "inet6" and self.pfsense.is_ipv4_network(address, False):
                (addr, bits) = self.pfsense.parse_ip_network(address, False, False)
                ret["network"] = addr + "/" + str(bits)
            elif ipprotocol != "inet" and self.pfsense.is_ipv6_network(address, False):
                (addr, bits) = self.pfsense.parse_ip_network(address, False, False)
                ret["network"] = addr + "/" + str(bits)
            elif self.pfsense.find_alias(address, "host") is not None or self.pfsense.find_alias(address, "network") is not None:
                ret["network"] = address
            else:
                vip_address = self.pfsense.get_virtual_ip_address(address)
                if vip_address and ipprotocol != "inet6" and self.pfsense.is_ipv4_address(vip_address):
                    ret["network"] = vip_address + "/32"
                elif vip_address and ipprotocol != "inet" and self.pfsense.is_ipv6_address(vip_address):
                    ret["network"] = vip_address + "/128"
                else:
                    self.module.fail_json(msg="Cannot parse address %s, not %s network or alias" % (address, ipprotocol))

        if ports is not None:
            self._parse_ports(obj, ports, "sourceport" if is_source else "dstport", param)

        if invert:
            ret["not"] = None
        obj[field] = ret

    def _parse_ports(self, obj, ports, field_port, param):
        """validate param address field and returns it as a dict"""
        if ports is not None:
            ports = ports.split("-")
            if len(ports) > 2 or ports[0] is None or ports[0] == "" or len(ports) == 2 and (ports[1] is None or ports[1] == ""):
                self.module.fail_json(msg="Cannot parse address %s" % (param))

            if not self.pfsense.is_port_or_alias(ports[0]):
                self.module.fail_json(msg="Cannot parse port %s, not port number or alias" % (ports[0]))
            obj[field_port] = ports[0]

            if len(ports) > 1:
                if not self.pfsense.is_port_or_alias(ports[1]):
                    self.module.fail_json(msg="Cannot parse port %s, not port number or alias" % (ports[1]))
                obj[field_port] += ":" + ports[1]

    def _parse_translated_address(self, obj):
        """validate param address field and returns it as a dict"""
        obj["target"] = ""
        obj["target_subnet"] = ""

        if self.params.get("address") is None or self.params["address"] == "":
            return

        param = self.params["address"]
        addr = self._split_address(param)
        if len(addr) > 2:
            self.module.fail_json(msg="Cannot parse address %s" % (param))

        address = addr[0]

        ports = addr[1] if len(addr) > 1 else None
        if address is not None and address != "":
            if self.pfsense.find_virtual_ip(address, fields=("subnet",)) is not None:
                obj["target"] = address
                obj["target_subnet"] = None
            elif self.pfsense.find_alias(address, "host") is not None or self.pfsense.find_alias(address, "network") is not None:
                obj["target"] = address
                if obj["poolopts"] != "" and not obj["poolopts"].startswith("round-robin"):
                    self.module.fail_json(msg="Only Round Robin pool options may be chosen when selecting an alias.")
                obj["target_subnet"] = "32"
            elif self.pfsense.is_ipv4_address(address):
                obj["target"] = address
                obj["target_subnet"] = "32"
            else:
                network = self.pfsense.parse_ip_network(address, False, False)
                if network is None:
                    vip_address = self.pfsense.get_virtual_ip_address(address)
                    if vip_address is None:
                        self.module.fail_json(msg="Cannot parse address %s, not IP or alias" % (address))
                    obj["target"] = vip_address
                    obj["target_subnet"] = None
                else:
                    obj["target"], prefix = network
                    obj["target_subnet"] = str(prefix)
            if self.params["ipprotocol"] != "inet46":
                self.pfsense.check_ip_address(obj["target"], self.params["ipprotocol"], "address")
            del obj["address"]

        self._parse_ports(obj, ports, "natport", param)

    def _validate_params(self):
        """do some extra checks on input parameters"""

        if self.params.get("after"):
            if self.params["after"] == self.params["descr"]:
                self.module.fail_json(msg="Cannot specify the current rule in after")
        elif self.params.get("before"):
            if self.params["before"] == self.params["descr"]:
                self.module.fail_json(msg="Cannot specify the current rule in before")

        if self.params.get("source_hash_key") is not None and self.params["source_hash_key"].startswith("0x"):
            hash = self.params["source_hash_key"][2:]
            if len(hash) != 32 or not all(c in hexdigits for c in hash):
                self.module.fail_json(msg='Incorrect format for source-hash key, "0x" must be followed by exactly 32 hexadecimal characters.')

    ##############################
    # XML processing
    #
    def _copy_and_add_target(self):
        """create the XML target_elt"""
        self.pfsense.copy_dict_to_element(self.obj, self.target_elt)
        self.diff["after"] = self.obj
        self._insert(self.target_elt)

    def _copy_and_update_target(self):
        """update the XML target_elt"""
        before = self.pfsense.element_to_dict(self.target_elt)
        self.diff["before"] = before

        # Remove empty/None optional fields from obj when the XML doesn't have them to avoid false change detection
        # (copy_dict_to_element would create empty elements and report changed=True even though the semantic value is unchanged)
        for field in ["poolopts", "source_hash_key", "target", "target_subnet", "address"]:
            if field in self.obj and (self.obj[field] == "" or self.obj[field] is None) and field not in before:
                del self.obj[field]

        # pfSense omits <target_subnet> for single-host IPs (implicit /32).
        # Don't create it if the target itself hasn't changed.
        if "target_subnet" in self.obj and "target_subnet" not in before and "target" in self.obj and before.get("target", "") == self.obj["target"]:
            del self.obj["target_subnet"]

        # pfSense XML may use either 'network' or 'address' as the key inside <source>/<destination>.
        # Adjust to match the existing XML to avoid a phantom sub-element swap.
        for field in ("source", "destination"):
            if field in self.obj and isinstance(self.obj[field], dict) and "network" in self.obj[field]:
                field_elt = self.target_elt.find(field)
                if field_elt is not None and field_elt.find("network") is None and field_elt.find("address") is not None:
                    self.obj[field]["address"] = self.obj[field].pop("network")

        # pfSense may store a special reference (e.g. 'other-subnet') in <target> instead of the raw IP.
        # When the existing XML target is not a plain IP and the semantic value hasn't changed, preserve it.
        if "target" in self.obj:
            xml_target_elt = self.target_elt.find("target")
            if xml_target_elt is not None and xml_target_elt.text:
                xml_target = xml_target_elt.text
                if xml_target != self.obj["target"] and not self.pfsense.is_ip_network(xml_target, strict=False):
                    self.obj["target"] = xml_target
                    if "target_subnet" in self.obj and self.target_elt.find("target_subnet") is None:
                        del self.obj["target_subnet"]

        # For presence-based booleans (true_val=''), pfSense may store the element text as 'yes' or '' - both mean "present/true".
        # Match the existing XML text so copy_dict_to_element doesn't see a difference.
        for param, (false_val, true_val) in NAT_OUTBOUND_BOOL_VALUES.items():
            if true_val == "" and param in self.obj and self.obj[param] == "":
                param_elt = self.target_elt.find(param)
                if param_elt is not None and param_elt.text is not None and param_elt.text != "":
                    self.obj[param] = param_elt.text

        changed = self.pfsense.copy_dict_to_element(self.obj, self.target_elt)
        self.diff["after"] = self.pfsense.element_to_dict(self.target_elt)
        if self._remove_deleted_params():
            changed = True

        if self._update_rule_position(self.target_elt):
            changed = True

        return (before, changed)

    def _find_first_rule_idx(self):
        """find the XML first rule idx"""
        for idx, rule_elt in enumerate(self.root_elt):
            if rule_elt.tag != "rule":
                continue
            return idx

        return len(self.root_elt)

    def _get_last_rule_xml_index(self):
        """get the XML index of the last rule, -1 if there is none"""
        return max((idx for idx, elt in enumerate(self.root_elt) if elt.tag == "rule"), default=-1)

    def _find_rule_by_descr(self, descr):
        """find the XML target_elt"""
        for idx, rule_elt in enumerate(self.root_elt):
            if rule_elt.tag != "rule":
                continue

            if rule_elt.find("descr").text == descr:
                return (rule_elt, idx)
        return (None, None)

    def _find_target(self):
        """find the XML target_elt"""
        for rule_elt in self.root_elt:
            if rule_elt.tag != "rule":
                continue

            if rule_elt.find("descr").text == self.obj["descr"]:
                return rule_elt
        return None

    def _get_expected_rule_position(self):
        """get expected rule position in interface/floating"""
        if self.before == "bottom":
            return self._get_last_rule_xml_index()
        elif self.after == "top":
            return self._find_first_rule_idx()
        elif self.after is not None:
            return self._get_rule_position(self.after) + 1
        elif self.before is not None:
            position = self._get_rule_position(self.before) - 1
            if position < 0:
                return self._find_first_rule_idx()
            return position
        else:
            position = self._get_rule_position(self.after, fail=False)
            if position is not None:
                return position
            return len(self.root_elt)
        return -1

    def _get_expected_rule_xml_index(self):
        """get expected rule index in xml"""
        if self.before == "bottom":
            return self._get_last_rule_xml_index() + 1
        elif self.after == "top":
            return self._find_first_rule_idx()
        elif self.after is not None:
            found, i = self._find_rule_by_descr(self.after)
            if found is not None:
                return i + 1
            else:
                self.module.fail_json(msg="Failed to insert after rule=%s" % (self.after))
        elif self.before is not None:
            found, i = self._find_rule_by_descr(self.before)
            if found is not None:
                return i
            else:
                self.module.fail_json(msg="Failed to insert before rule=%s" % (self.before))
        else:
            found, i = self._find_rule_by_descr(self.obj["descr"])
            if found is not None:
                return i
            return len(self.root_elt)
        return -1

    @staticmethod
    def _get_params_to_remove():
        """returns the list of params to remove if they are not set"""
        return ["disabled", "nonat", "invert", "staticnatport", "nosync", "dstport", "natport", "ipprotocol", "protocol"]

    def _get_rule_position(self, descr=None, fail=True):
        """get rule position in interface/floating"""
        if descr is None:
            descr = self.obj["descr"]

        (res, idx) = self._find_rule_by_descr(descr)
        if fail and res is None:
            self.module.fail_json(msg="Failed to find rule=%s" % (descr))
        return idx

    def _insert(self, rule_elt):
        """insert rule into xml"""
        rule_xml_idx = self._get_expected_rule_xml_index()
        self.root_elt.insert(rule_xml_idx, rule_elt)

    def _update_rule_position(self, rule_elt):
        """move rule in xml if required"""
        current_position = self._get_rule_position()
        expected_position = self._get_expected_rule_position()
        if current_position == expected_position:
            self.position_changed = False
            return False

        self.root_elt.remove(rule_elt)
        self._insert(rule_elt)
        self.position_changed = True
        return True

    ##############################
    # run
    #
    def _update(self):
        """make the target pfsense reload"""
        return self.pfsense.phpshell("""require_once("filter.inc");
if (filter_configure() != 0) exit(1);
clear_subsystem_dirty('natconf'); clear_subsystem_dirty('filter');""")

    ##############################
    # Logging
    #
    @staticmethod
    def fvalue_protocol(value):
        """boolean value formatting function"""
        if value is None or value == "none":
            return "any"

        return value

    @staticmethod
    def fvalue_ipprotocol(value):
        """boolean value formatting function"""
        if value is None or value == "none":
            return "inet46"

        return value

    def _log_fields(self, before=None):
        """generate pseudo-CLI command fields parameters to create an obj"""
        values = ""
        fafter = self._obj_to_log_fields(self.obj)
        if before is None:
            values += self.format_cli_field(self.params, "disabled", fvalue=self.fvalue_bool, default=False)
            values += self.format_cli_field(self.params, "nonat", fvalue=self.fvalue_bool, default=False)
            values += self.format_cli_field(self.params, "interface")
            values += self.format_cli_field(self.params, "ipprotocol", fvalue=self.fvalue_ipprotocol, default="inet46")
            values += self.format_cli_field(self.params, "protocol", fvalue=self.fvalue_protocol, default="any")
            values += self.format_cli_field(self.params, "source")
            values += self.format_cli_field(self.params, "destination")
            values += self.format_cli_field(self.params, "invert", fvalue=self.fvalue_bool, default=False)
            values += self.format_cli_field(fafter, "address", default="")
            values += self.format_cli_field(self.params, "poolopts", default="")
            values += self.format_cli_field(self.obj, "source_hash_key", default="")
            values += self.format_cli_field(self.params, "staticnatport", fvalue=self.fvalue_bool, default=False)
            values += self.format_cli_field(self.params, "nosync", fvalue=self.fvalue_bool, default=False)
            values += self.format_cli_field(self.params, "after")
            values += self.format_cli_field(self.params, "before")
        else:
            fbefore = self._obj_to_log_fields(before)
            fafter["before"] = self.before
            fafter["after"] = self.after

            values += self.format_updated_cli_field(self.obj, before, "disabled", fvalue=self.fvalue_bool, default=False, add_comma=(values))
            values += self.format_updated_cli_field(self.obj, before, "nonat", fvalue=self.fvalue_bool, default=False, add_comma=(values))
            values += self.format_updated_cli_field(fafter, fbefore, "interface", add_comma=(values))
            values += self.format_updated_cli_field(self.obj, before, "ipprotocol", fvalue=self.fvalue_ipprotocol, add_comma=(values))
            values += self.format_updated_cli_field(self.obj, before, "protocol", fvalue=self.fvalue_protocol, add_comma=(values))
            values += self.format_updated_cli_field(fafter, fbefore, "source", add_comma=(values))
            values += self.format_updated_cli_field(fafter, fbefore, "destination", add_comma=(values))
            values += self.format_updated_cli_field(self.obj, before, "invert", fvalue=self.fvalue_bool, default=False, add_comma=(values))
            values += self.format_updated_cli_field(fafter, fbefore, "address", default="", add_comma=(values))
            values += self.format_updated_cli_field(self.obj, before, "poolopts", default="", add_comma=(values))
            values += self.format_updated_cli_field(self.obj, before, "source_hash_key", default="", add_comma=(values))
            values += self.format_updated_cli_field(self.obj, before, "staticnatport", fvalue=self.fvalue_bool, default=False, add_comma=(values))
            values += self.format_updated_cli_field(self.obj, before, "nosync", fvalue=self.fvalue_bool, default=False, add_comma=(values))
            if self.position_changed:
                values += self.format_updated_cli_field(fafter, {}, "after", log_none=False, add_comma=(values))
                values += self.format_updated_cli_field(fafter, {}, "before", log_none=False, add_comma=(values))

        return values

    def _obj_address_to_log_field(self, rule, addr, target, port):
        """return formated address from dict"""
        field = ""
        if addr in rule:
            # pfSense XML may use 'address' instead of 'network' as the key
            actual_target = target
            if target not in rule[addr] and target == "network" and "address" in rule[addr]:
                actual_target = "address"
            if actual_target in rule[addr]:
                address = rule[addr][actual_target]
                if self.pfsense.get_interface_elt(address) is not None:
                    field = "NET:"
                field += address
            elif addr == "destination" and "any" in rule[addr]:
                field = "any"

        if port in rule and rule[port] is not None and rule[port] != "":
            if self.pfsense.is_ipv6_network(field, strict=False):
                field = f"[{field}]"
            field += ":"
            field += rule[port].replace(":", "-")

        return field

    def _obj_to_log_fields(self, rule):
        """return formated source and destination from dict"""
        res = {}
        res["source"] = self._obj_address_to_log_field(rule, "source", "network", "sourceport")
        res["destination"] = self._obj_address_to_log_field(rule, "destination", "network", "dstport")
        res["interface"] = self.pfsense.get_interface_display_name(rule["interface"])

        if rule.get("target", "") != "":
            if not self.pfsense.is_ip_network(rule["target"], strict=False) or rule.get("target_subnet") is None:
                res["address"] = rule["target"]
            else:
                res["address"] = rule["target"] + "/" + rule["target_subnet"]
        if rule.get("natport", "") != "":
            if self.pfsense.is_ipv6_network(res["address"], strict=False):
                res["address"] = f"[{res['address']}]"
            res["address"] += ":"
            res["address"] += rule["natport"].replace(":", "-")
        return res
