# -*- coding: utf-8 -*-

# Copyright: (c) 2024, David Rosado <davidrosza0@gmail.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from ipaddress import ip_address, ip_network
import re

from ansible_collections.pfsensible.core.plugins.module_utils.module_base import PFSenseModuleBase
from ansible_collections.pfsensible.core.plugins.module_utils.dhcp_common import (
    DHCP_DNS_APPLY_PHP,
    DNSREG_POLICIES,
    NUMBEROPTION_SPEC,
    dns_registration,
    early_dns_entries,
    encode_custom_kea_config,
    fvalue_custom_kea_config,
    fvalue_numberoptions,
    kea_dns_context,
    keep_empty_ddns_fields,
    numberoptions_to_obj,
    validate_numberoptions,
)

MAC_LIST_OPTIONS = ("mac_allow", "mac_deny")

# The options added in 0.8.0. When one is not set, the stored value is kept. When its value is the one pfSense reads
# for a missing field, and the field is missing or holds that value, nothing is written.
KEA_OPTIONS_NEUTRAL = dict(
    dnsregpolicy="default",
    earlydnsregpolicy="default",
    ddnsdomainprimaryport="",
    ddnsdomainsecondary="",
    ddnsdomainsecondaryport="",
    filename32arm="",
    filename64arm="",
    uefihttpboot="",
)
DDNS_PORT_OPTIONS = ("ddnsdomainprimaryport", "ddnsdomainsecondaryport")

REDACTED = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"
REDACTED_PREVIOUS = "(previous value)"

# The keys services_dhcp.php stores in a server and in its pools, and services_dhcp_edit.php in a static mapping
DHCPSERVER_SECRET_FIELDS = ("ddnsdomainkey", "omapi_key")

DHCPSERVER_ARGUMENT_SPEC = dict(
    state=dict(type="str", default="present", choices=["present", "absent"]),
    interface=dict(required=True, type="str"),
    enable=dict(type="bool", default=True),
    range_from=dict(type="str"),
    range_to=dict(type="str"),
    failover_peerip=dict(type="str"),
    defaultleasetime=dict(type="int"),
    maxleasetime=dict(type="int"),
    netmask=dict(type="str"),
    gateway=dict(type="str"),
    domain=dict(type="str"),
    domainsearchlist=dict(type="str"),
    dnsregpolicy=dict(type="str", choices=DNSREG_POLICIES),
    earlydnsregpolicy=dict(type="str", choices=DNSREG_POLICIES),
    ddnsdomain=dict(type="str"),
    ddnsdomainprimary=dict(type="str"),
    ddnsdomainprimaryport=dict(type="str"),
    ddnsdomainsecondary=dict(type="str"),
    ddnsdomainsecondaryport=dict(type="str"),
    ddnsdomainkeyname=dict(type="str", no_log=False),
    ddnsdomainkeyalgorithm=dict(type="str", default="hmac-md5", choices=["hmac-md5", "hmac-sha1", "hmac-sha224", "hmac-sha256", "hmac-sha384", "hmac-sha512"]),
    ddnsdomainkey=dict(type="str", no_log=True),
    mac_allow=dict(type="list", elements="str"),
    mac_deny=dict(type="list", elements="str"),
    ddnsclientupdates=dict(type="str", default="allow", choices=["allow", "deny", "ignore"]),
    tftp=dict(type="str"),
    ldap=dict(type="str"),
    netboot=dict(type="bool"),
    nextserver=dict(type="str"),
    filename=dict(type="str"),
    filename32=dict(type="str"),
    filename64=dict(type="str"),
    filename32arm=dict(type="str"),
    filename64arm=dict(type="str"),
    uefihttpboot=dict(type="str"),
    rootpath=dict(type="str"),
    numberoptions=dict(type="list", elements="dict", options=NUMBEROPTION_SPEC),
    custom_kea_config=dict(type="dict"),
    winsserver=dict(type="list", elements="str"),
    dnsserver=dict(type="list", elements="str"),
    ntpserver=dict(type="list", elements="str"),
    ignorebootp=dict(type="bool"),
    denyunknown=dict(type="str", choices=["disabled", "enabled", "class"]),
    nonak=dict(type="bool"),
    ignoreclientuids=dict(type="bool"),
    staticarp=dict(type="bool"),
    dhcpleaseinlocaltime=dict(type="bool", aliases=["dhcpinlocaltime"]),
    statsgraph=dict(type="bool"),
    disablepingcheck=dict(type="bool"),
)


DHCP_SERVER_FORCE = dict.fromkeys(
    (
        "range_from",
        "range_to",
        "failover_peerip",
        "defaultleasetime",
        "maxleasetime",
        "netmask",
        "gateway",
        "domain",
        "domainsearchlist",
        "ddnsdomain",
        "ddnsdomainprimary",
        "ddnsdomainkeyname",
        "ddnsdomainkey",
        "ddnsclientupdates",
        "tftp",
        "ldap",
        "nextserver",
        "filename",
        "filename32",
        "filename64",
        "rootpath",
        "numberoptions",
        "mac_allow",
        "mac_deny",
    ),
    "",
)
DHCP_SERVER_FORCE["ddnsdomainkeyalgorithm"] = "hmac-md5"


class PFSenseDHCPServerModule(PFSenseModuleBase):
    """module managing pfsense DHCP server settings"""

    @staticmethod
    def get_argument_spec():
        """return argument spec"""
        return DHCPSERVER_ARGUMENT_SPEC

    ##############################
    # init
    #
    def __init__(self, module, pfsense=None):
        super(PFSenseDHCPServerModule, self).__init__(
            module,
            pfsense,
            key=None,
            bool_style="absent/present",
            bool_values={"dhcpleaseinlocaltime": (None, "yes"), "statsgraph": (None, "yes")},
            non_xml_params=("interface", "custom_kea_config"),
            map_param=[("range_from", "range/from"), ("range_to", "range/to")],
            arg_route={
                **{param: {"parse": PFSenseDHCPServerModule._parse_mac_list} for param in MAC_LIST_OPTIONS},
                "denyunknown": {"remove_if": "disabled"},
                "numberoptions": {"parse": PFSenseDHCPServerModule._parse_numberoptions},
            },
            param_force=DHCP_SERVER_FORCE,
        )
        self.name = "pfsense_dhcp_server"
        self.obj = dict()

        self.root_elt = self.pfsense.get_element("dhcpd", create_node=True)
        self.target = None
        self.network = None
        # The other DHCP servers whose dhcpleaseinlocaltime changed, and whether the DNS Resolver must be reconfigured
        self.localtime_servers = []
        self.dns_changed = False

    ##############################
    # params processing
    #
    def _get_logical_interface(self, interface):
        """Find the logical interface name"""
        for iface in self.pfsense.interfaces:
            # Check if it matches the logical name (e.g., 'lan', 'wan', 'opt1')
            if iface.tag.lower() == interface.lower():
                return iface.tag

            # Check if it matches the physical interface name (e.g., 'em0', 'igb0')
            if_elt = iface.find("if")
            if if_elt is not None and if_elt.text.strip().lower() == interface.lower():
                return iface.tag

            # Check if it matches the interface description
            descr_elt = iface.find("descr")
            if descr_elt is not None and descr_elt.text.strip().lower() == interface.lower():
                return iface.tag

        return None

    def _is_valid_netif(self, netif):
        for nic in self.pfsense.interfaces:
            if nic.tag == netif:
                if nic.find("ipaddr") is not None:
                    ipaddr = nic.find("ipaddr").text
                    if ipaddr is not None:
                        if nic.find("subnet") is not None:
                            subnet = int(nic.find("subnet").text)
                            if subnet < 31:
                                self.network = ip_network("{0}/{1}".format(ipaddr, subnet), strict=False)
                                return True
        return False

    def _is_valid_macaddr(self, macaddr):
        return bool(re.fullmatch(r"(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}", macaddr, re.I))

    def _parse_mac_list(self, name, params, obj):
        obj[name] = ",".join(params[name])

    def _parse_numberoptions(self, name, params, obj):
        obj[name] = numberoptions_to_obj(params[name])

    def _validate_kea_options(self):
        """the checks services_dhcp.php does on the options added in 0.8.0"""
        params = self.params
        for option, label in zip(DDNS_PORT_OPTIONS, ("primary", "secondary")):
            port = params.get(option)
            if port and not (re.fullmatch(r"[0-9]+", port) and 1 <= int(port) <= 65535):
                self.module.fail_json(msg=f"A valid {label} DDNS port number must be specified.")
        secondary = params.get("ddnsdomainsecondary")
        if secondary and not (self.pfsense.is_ipv4_address(secondary) or self.pfsense.is_ipv6_address(secondary)):
            self.module.fail_json(msg="A valid secondary domain name server IP address must be specified for the dynamic domain name.")
        error = validate_numberoptions(params.get("numberoptions") or [])
        if error:
            self.module.fail_json(msg=error)

    def _validate_params(self):
        """do some extra checks on input parameters"""
        params = self.params

        self.target = self._get_logical_interface(params["interface"])
        if self.target is None or self.target.lower() == "wan":
            self.module.fail_json(msg=f"The specified interface {params['interface']} is not a valid logical interface or cannot be mapped to one")

        if not self._is_valid_netif(self.target):
            self.module.fail_json(msg=f"The specified interface {params['interface']} is not a valid logical interface")

        if params["state"] == "present" and params["enable"]:
            if params.get("range_from") is None or params.get("range_to") is None:
                self.module.fail_json(msg=f"The specified interface {params['interface']}'requires an IP range")

            if not self.pfsense.is_ipv4_address(params["range_from"]):
                self.module.fail_json(msg="The 'range_from' address is not a valid IPv4 address")
            if not self.pfsense.is_ipv4_address(params["range_to"]):
                self.module.fail_json(msg="The 'range_to' address is not a valid IPv4 address")

            if not ip_address(params["range_from"]) in self.network or not ip_address(params["range_to"]) in self.network:
                self.module.fail_json(msg=f"The IP address must lie in the {params['interface']} subnet")

            if ip_address(params["range_from"]) >= ip_address(params["range_to"]):
                self.module.fail_json(msg=f"The interface {params['interface']} must have a valid IP range pool")

            if params.get("gateway"):
                if not self.pfsense.is_ipv4_address(params["gateway"]):
                    self.module.fail_json(msg="The 'gateway' is not a valid IPv4 address")

            if params.get("mac_allow"):
                for macaddr in params["mac_allow"]:
                    is_valid = self._is_valid_macaddr(macaddr)
                    if not is_valid:
                        self.module.fail_json(msg=f"The MAC address {macaddr} is invalid")

            if params.get("mac_deny"):
                for macaddr in params["mac_deny"]:
                    is_valid = self._is_valid_macaddr(macaddr)
                    if not is_valid:
                        self.module.fail_json(msg=f"The MAC address {macaddr} is invalid")

            if params.get("denyunknown") not in [None, "disabled", "enabled", "class"]:
                self.module.fail_json(msg=f"The option {params['denyunknown']} is invalid, use 'disabled', 'enabled' or 'class'")

        if params["state"] == "present":
            self._validate_kea_options()

    def _params_to_obj(self, obj=None):
        """return a dict from module params"""
        obj = super(PFSenseDHCPServerModule, self)._params_to_obj(obj)
        if self.params["state"] != "present":
            return obj

        target_elt = self._find_target()
        stored = self.pfsense.element_to_dict(target_elt) if target_elt is not None else {}
        for option, neutral in KEA_OPTIONS_NEUTRAL.items():
            if obj.get(option) == neutral and (stored.get(option) or neutral) == neutral:
                del obj[option]
        # These fields are still written on a new server
        if target_elt is not None:
            keep_empty_ddns_fields(obj, stored, ("ddnsclientupdates", "ddnsdomainkeyalgorithm"))
        wanted = self.params.get("custom_kea_config")
        if wanted is not None and (wanted or stored.get("custom_kea_config")):
            obj["custom_kea_config"] = encode_custom_kea_config(wanted, stored.get("custom_kea_config"))
        return obj

    ##############################
    # XML processing
    #
    def _remove_deleted_params(self):
        changed = super(PFSenseDHCPServerModule, self)._remove_deleted_params()
        # Older versions wrote one element per MAC. The first now holds the entire list.
        for option in MAC_LIST_OPTIONS:
            for duplicate in self.target_elt.findall(option)[1:]:
                self.target_elt.remove(duplicate)
                changed = True
        return changed

    def _get_params_to_remove(self):
        """returns the list of params to remove if they are not set"""
        # Before 0.8.0, dhcpleaseinlocaltime was written as dhcpinlocaltime, which pfSense does not read
        params = ["enable", "ignorebootp", "nonak", "ignoreclientuids", "staticarp", "disablepingcheck", "dhcpinlocaltime", "statsgraph"]
        params.extend(self._get_params_to_clear())
        for option in ("netboot", "dhcpleaseinlocaltime"):
            if self.params.get(option) is False:
                params.append(option)
        return params

    def _set_lease_local_time(self):
        """pfSense shows the lease times in local time when any DHCP server has dhcpleaseinlocaltime. As services_dhcp.php
        does, set it on every DHCP server, or remove it from all of them."""
        wanted = self.params.get("dhcpleaseinlocaltime")
        if wanted is None:
            return
        for server_elt in self.root_elt:
            # dhcpddata holds the lease backup of the RAM disk, not a server
            if server_elt is self.target_elt or server_elt.tag == "dhcpddata" or len(server_elt) == 0:
                continue
            current = server_elt.find("dhcpleaseinlocaltime")
            if wanted and (current is None or current.text != "yes"):
                if current is None:
                    current = self.pfsense.new_element("dhcpleaseinlocaltime")
                    server_elt.append(current)
                current.text = "yes"
            elif not wanted and current is not None:
                server_elt.remove(current)
            else:
                continue
            self.localtime_servers.append(server_elt.tag)

        if self.localtime_servers:
            for server in self.localtime_servers:
                self.result["commands"].append("update {0} '{1}' set dhcpleaseinlocaltime={2}".format(self._get_module_name(True), server, wanted))
            if not self.result["changed"]:
                self.change_descr = "ansible {0} updated dhcpleaseinlocaltime".format(self._get_module_name())
            self.result["changed"] = True

    def _note_dns_change(self, before, after):
        """with Kea, the DNS Resolver gets the leases and the static mappings of the servers that register them"""
        is_kea, kea, domain = kea_dns_context(self.pfsense)
        if not is_kea:
            return
        if dns_registration(kea, before) != dns_registration(kea, after) or early_dns_entries(kea, before, domain) != early_dns_entries(kea, after, domain):
            self.dns_changed = True

    def _create_target(self):
        """create the XML target_elt"""
        return self.pfsense.new_element(self.target)

    def _find_target(self):
        """find the XML target_elt"""
        return self.pfsense.get_element(self.target, root_elt=self.root_elt)

    ##############################
    # Logging
    #
    def _get_obj_name(self):
        """return obj's name"""
        return f"'{self.target}'"

    def _log_fields(self, before=None):
        """generate pseudo-CLI command fields parameters to create an obj"""
        values = ""
        if before is None:
            values += self.format_cli_field(self.obj, "enable", fvalue=self.fvalue_bool)
            values += self.format_cli_field(self.obj["range"], "from", fname="range_from")
            values += self.format_cli_field(self.obj["range"], "to", fname="range_to")
            values += self.format_cli_field(self.obj, "failover_peerip")
            values += self.format_cli_field(self.obj, "defaultleasetime")
            values += self.format_cli_field(self.obj, "maxleasetime")
            values += self.format_cli_field(self.obj, "netmask")
            values += self.format_cli_field(self.obj, "gateway")
            values += self.format_cli_field(self.obj, "domain")
            values += self.format_cli_field(self.obj, "domainsearchlist")
            values += self.format_cli_field(self.obj, "dnsregpolicy")
            values += self.format_cli_field(self.obj, "earlydnsregpolicy")
            values += self.format_cli_field(self.obj, "ddnsdomain")
            values += self.format_cli_field(self.obj, "ddnsdomainprimary")
            values += self.format_cli_field(self.obj, "ddnsdomainprimaryport")
            values += self.format_cli_field(self.obj, "ddnsdomainsecondary")
            values += self.format_cli_field(self.obj, "ddnsdomainsecondaryport")
            values += self.format_cli_field(self.obj, "ddnsdomainkeyname")
            values += self.format_cli_field(self.obj, "ddnsdomainkeyalgorithm")
            values += self.format_cli_field(self.obj, "ddnsdomainkey")
            values += self.format_cli_field(self.obj, "mac_allow")
            values += self.format_cli_field(self.obj, "mac_deny")
            values += self.format_cli_field(self.obj, "ddnsclientupdates")
            values += self.format_cli_field(self.obj, "tftp")
            values += self.format_cli_field(self.obj, "ldap")
            values += self.format_cli_field(self.obj, "netboot", fvalue=self.fvalue_bool)
            values += self.format_cli_field(self.obj, "nextserver")
            values += self.format_cli_field(self.obj, "filename")
            values += self.format_cli_field(self.obj, "filename32")
            values += self.format_cli_field(self.obj, "filename64")
            values += self.format_cli_field(self.obj, "filename32arm")
            values += self.format_cli_field(self.obj, "filename64arm")
            values += self.format_cli_field(self.obj, "uefihttpboot")
            values += self.format_cli_field(self.obj, "rootpath")
            values += self.format_cli_field(self.obj, "numberoptions", fvalue=fvalue_numberoptions)
            values += self.format_cli_field(self.obj, "custom_kea_config", fvalue=fvalue_custom_kea_config)
            values += self.format_cli_field(self.obj, "denyunknown")
            values += self.format_cli_field(self.obj, "dhcpleaseinlocaltime", fvalue=self.fvalue_bool)
        else:
            values += self.format_updated_cli_field(self.obj, before, "enable", fvalue=self.fvalue_bool)
            values += self.format_updated_cli_field(self.obj["range"], before["range"], "from", fname="range_from")
            values += self.format_updated_cli_field(self.obj["range"], before["range"], "to", fname="range_to")
            values += self.format_updated_cli_field(self.obj, before, "failover_peerip")
            values += self.format_updated_cli_field(self.obj, before, "defaultleasetime")
            values += self.format_updated_cli_field(self.obj, before, "maxleasetime")
            values += self.format_updated_cli_field(self.obj, before, "netmask")
            values += self.format_updated_cli_field(self.obj, before, "gateway")
            values += self.format_updated_cli_field(self.obj, before, "domain")
            values += self.format_updated_cli_field(self.obj, before, "domainsearchlist")
            # The options added in 0.8.0 and the DDNS fields stored empty may be left out of obj: compare the stored values
            after = self.diff["after"]
            values += self.format_updated_cli_field(after, before, "dnsregpolicy")
            values += self.format_updated_cli_field(after, before, "earlydnsregpolicy")
            values += self.format_updated_cli_field(self.obj, before, "ddnsdomain")
            values += self.format_updated_cli_field(self.obj, before, "ddnsdomainprimary")
            values += self.format_updated_cli_field(after, before, "ddnsdomainprimaryport")
            values += self.format_updated_cli_field(after, before, "ddnsdomainsecondary")
            values += self.format_updated_cli_field(after, before, "ddnsdomainsecondaryport")
            values += self.format_updated_cli_field(self.obj, before, "ddnsdomainkeyname")
            values += self.format_updated_cli_field(after, before, "ddnsdomainkeyalgorithm")
            values += self.format_updated_cli_field(self.obj, before, "ddnsdomainkey")
            values += self.format_updated_cli_field(self.obj, before, "mac_allow")
            values += self.format_updated_cli_field(self.obj, before, "mac_deny")
            values += self.format_updated_cli_field(after, before, "ddnsclientupdates")
            values += self.format_updated_cli_field(self.obj, before, "tftp")
            values += self.format_updated_cli_field(self.obj, before, "ldap")
            if self.params.get("netboot") is not None:
                values += self.format_updated_cli_field(self.obj, before, "netboot", fvalue=self.fvalue_bool)
            values += self.format_updated_cli_field(self.obj, before, "nextserver")
            values += self.format_updated_cli_field(self.obj, before, "filename")
            values += self.format_updated_cli_field(self.obj, before, "filename32")
            values += self.format_updated_cli_field(self.obj, before, "filename64")
            values += self.format_updated_cli_field(after, before, "filename32arm")
            values += self.format_updated_cli_field(after, before, "filename64arm")
            values += self.format_updated_cli_field(after, before, "uefihttpboot")
            values += self.format_updated_cli_field(self.obj, before, "rootpath")
            values += self.format_updated_cli_field(self.obj, before, "numberoptions", fvalue=fvalue_numberoptions)
            values += self.format_updated_cli_field(after, before, "custom_kea_config", fvalue=fvalue_custom_kea_config)
            values += self.format_updated_cli_field(self.obj, before, "denyunknown")
            # dhcpd_date_adjust_gmt() checks for yes
            localtime = [dict(dhcpleaseinlocaltime=server.get("dhcpleaseinlocaltime") == "yes") for server in (after, before)]
            values += self.format_updated_cli_field(localtime[0], localtime[1], "dhcpleaseinlocaltime", fvalue=self.fvalue_bool)
        return values

    ##############################
    # run
    #
    def _update(self):
        """make the target pfsense reload"""
        if self.dns_changed:
            return self.pfsense.phpshell(DHCP_DNS_APPLY_PHP)
        return self.pfsense.phpshell("""
            require_once("util.inc");
            require_once("services.inc");
            services_dhcpd_configure();
            """)

    def _pre_remove_target_elt(self):
        self.diff["after"] = {}
        if self.target_elt is not None:
            self.diff["before"] = self.pfsense.element_to_dict(self.target_elt)
        else:
            self.diff["before"] = {}

    @staticmethod
    def _redact_entry(entry):
        """hide the keys of a pool or a static mapping"""
        if not isinstance(entry, dict):
            return entry
        redacted = dict(entry)
        for field in DHCPSERVER_SECRET_FIELDS:
            if entry.get(field):
                redacted[field] = REDACTED
        return redacted

    def _run_post(self):
        if self.result["changed"]:
            self._note_dns_change(self.diff["before"], self.diff["after"])
        if self.params["state"] == "present":
            self._set_lease_local_time()

        # The diff holds the stored server, with its pools and static mappings. Ansible only hides the key given to this task:
        # hide the stored ones too, and give the previous key of the server another placeholder so that the diff still shows a change
        before, after = dict(self.diff["before"]), dict(self.diff["after"])
        for field in DHCPSERVER_SECRET_FIELDS:
            if before.get(field):
                before[field] = REDACTED_PREVIOUS if after.get(field) and after[field] != before[field] else REDACTED
            if after.get(field):
                after[field] = REDACTED
        for snapshot in (before, after):
            for child in ("pool", "staticmap"):
                entries = snapshot.get(child)
                if isinstance(entries, list):
                    snapshot[child] = [self._redact_entry(entry) for entry in entries]
                elif entries is not None:
                    snapshot[child] = self._redact_entry(entries)
        self.diff["before"], self.diff["after"] = before, after
