# -*- coding: utf-8 -*-

# Copyright: (c) 2023, Carlos Rodrigues <cmarodrigues@gmail.com>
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
    early_dns_entry,
    encode_custom_kea_config,
    fvalue_custom_kea_config,
    kea_dns_context,
    keep_empty_ddns_fields,
    numberoptions_to_obj,
    validate_numberoptions,
)

DHCP_STATIC_ARGUMENT_SPEC = dict(
    name=dict(type="str", aliases=["cid"]),
    macaddr=dict(type="str"),
    netif=dict(type="str"),
    ipaddr=dict(type="str"),
    hostname=dict(type="str"),
    descr=dict(type="str"),
    earlydnsregpolicy=dict(type="str", choices=DNSREG_POLICIES),
    filename=dict(type="str"),
    rootpath=dict(type="str"),
    defaultleasetime=dict(type="str"),
    maxleasetime=dict(type="str"),
    gateway=dict(type="str"),
    domain=dict(type="str"),
    domainsearchlist=dict(type="str"),
    winsserver=dict(type="list", elements="str"),
    dnsserver=dict(type="list", elements="str"),
    ntpserver=dict(type="list", elements="str"),
    ddnsdomain=dict(type="str"),
    ddnsdomainprimary=dict(type="str"),
    ddnsdomainsecondary=dict(type="str"),
    ddnsdomainkeyname=dict(type="str", no_log=False),
    ddnsdomainkeyalgorithm=dict(type="str", choices=["hmac-md5", "hmac-sha1", "hmac-sha224", "hmac-sha256", "hmac-sha384", "hmac-sha512"]),
    ddnsdomainkey=dict(type="str", no_log=True),
    tftp=dict(type="str"),
    ldap=dict(type="str"),
    nextserver=dict(type="str"),
    filename32=dict(type="str"),
    filename64=dict(type="str"),
    filename32arm=dict(type="str"),
    filename64arm=dict(type="str"),
    uefihttpboot=dict(type="str"),
    numberoptions=dict(type="list", elements="dict", options=NUMBEROPTION_SPEC),
    custom_kea_config=dict(type="dict"),
    arp_table_static_entry=dict(default=False, type="bool"),
    state=dict(type="str", default="present", choices=["present", "absent"]),
)

DHCP_STATIC_REQUIRED_IF = [
    ["arp_table_static_entry", True, ["ipaddr"]],
]

DHCP_STATIC_REQUIRED_ONE_OF = [
    ("name", "macaddr"),
]


DHCP_STATIC_FORCE = dict.fromkeys(
    (
        "name",
        "macaddr",
        "ipaddr",
        "hostname",
        "descr",
        "filename",
        "rootpath",
        "defaultleasetime",
        "maxleasetime",
        "gateway",
        "domain",
        "domainsearchlist",
        "ddnsdomain",
        "ddnsdomainprimary",
        "ddnsdomainsecondary",
        "ddnsdomainkeyname",
        "ddnsdomainkey",
        "tftp",
        "ldap",
        "nextserver",
        "filename32",
        "filename64",
        "filename32arm",
        "filename64arm",
        "uefihttpboot",
        "numberoptions",
    ),
    "",
)
DHCP_STATIC_FORCE["ddnsdomainkeyalgorithm"] = "hmac-md5"


class PFSenseDHCPStaticModule(PFSenseModuleBase):
    """module managing pfsense dhcp static configuration"""

    @staticmethod
    def get_argument_spec():
        """return argument spec"""
        return DHCP_STATIC_ARGUMENT_SPEC

    ##############################
    # init
    #
    def __init__(self, module, pfsense=None):
        super(PFSenseDHCPStaticModule, self).__init__(
            module,
            pfsense,
            key=None,
            bool_style="absent/present",
            non_xml_params=("netif", "custom_kea_config"),
            map_param=[("name", "cid"), ("macaddr", "mac")],
            arg_route={
                "macaddr": {"parse": PFSenseDHCPStaticModule._parse_mac},
                "numberoptions": {"parse": PFSenseDHCPStaticModule._parse_numberoptions},
            },
            param_force=DHCP_STATIC_FORCE,
        )
        self.name = "pfsense_dhcp_static"
        # Override for use with aggregate
        self.argument_spec = DHCP_STATIC_ARGUMENT_SPEC
        self.dhcpd = self.pfsense.get_element("dhcpd")
        self.root_elt = None
        self.staticmaps = None
        # Whether a mapping the DNS Resolver registers early changed, for any of the mappings processed
        self.dns_changed = False

    ##############################
    # params processing
    #
    def _validate_params(self):
        """do some extra checks on input parameters"""

        params = self.params

        if params["macaddr"] is not None and re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", params["macaddr"]) is None:
            self.module.fail_json(msg="A valid MAC address must be specified.")

        if params["netif"] is not None:
            if self.pfsense.is_interface_group(params["netif"]):
                self.module.fail_json(msg="DHCP cannot be configured for interface groups")
            else:
                netif = self.pfsense.parse_interface(params["netif"])
        else:
            netif = None

        # find staticmaps and determine interface
        self._find_staticmaps(netif)

        if params["ipaddr"] is not None:
            addr = ip_address("{0}".format(params["ipaddr"]))
            if addr not in self.network:
                self.module.fail_json(msg="The IP address must lie in the {0} subnet.".format(self.netif))

        error = validate_numberoptions(params.get("numberoptions") or [])
        if error:
            self.module.fail_json(msg=error)

    def _parse_mac(self, name, params, obj):
        obj[name] = params[name].lower()

    def _parse_numberoptions(self, name, params, obj):
        obj[name] = numberoptions_to_obj(params[name])

    def _params_to_obj(self, obj=None):
        """return a dict from module params"""
        obj = super(PFSenseDHCPStaticModule, self)._params_to_obj(obj)
        if self.params.get("state", "present") != "present":
            return obj

        # The options added in 0.8.0: when one is not set, the stored value is kept. A missing policy reads as default,
        # a missing custom configuration as empty: nothing is written for them.
        target_elt = self._find_target()
        stored = self.pfsense.element_to_dict(target_elt) if target_elt is not None else {}
        if obj.get("earlydnsregpolicy") == "default" and (stored.get("earlydnsregpolicy") or "default") == "default":
            del obj["earlydnsregpolicy"]
        # The DDNS key algorithm is still written on a new mapping
        if target_elt is not None:
            keep_empty_ddns_fields(obj, stored, ("ddnsdomainkeyalgorithm",))
        wanted = self.params.get("custom_kea_config")
        if wanted is not None and (wanted or stored.get("custom_kea_config")):
            obj["custom_kea_config"] = encode_custom_kea_config(wanted, stored.get("custom_kea_config"))
        return obj

    ##############################
    # XML processing
    #
    def _is_valid_netif(self, netif):
        for nic in self.pfsense.interfaces:
            if nic.tag == netif:
                if nic.find("ipaddr") is not None:
                    ipaddr = nic.find("ipaddr").text
                    if ipaddr is not None:
                        if nic.findtext("subnet"):
                            subnet = int(nic.find("subnet").text)
                            if subnet < 31:
                                self.network = ip_network("{0}/{1}".format(ipaddr, subnet), strict=False)
                                return True
        return False

    def _find_staticmaps(self, netif=None):
        # Reset per item, so a single instance can process many (pfsense_aggregate)
        self.root_elt = None
        for e in self.dhcpd:
            if netif is None or e.tag == netif:
                if e.find("enable") is not None:
                    if self._is_valid_netif(e.tag):
                        if self.root_elt is not None:
                            self.module.fail_json(msg="Multiple DHCP servers enabled and no netif specified")
                        self.root_elt = e
                        self.netif = e.tag
                        self.staticmaps = self.root_elt.findall("staticmap")
                        if netif is not None:
                            break

        if self.root_elt is None:
            if netif is None:
                self.module.fail_json(msg="No DHCP configuration")
            else:
                self.module.fail_json(msg="No DHCP configuration found for netif='{0}'".format(netif))

        self.result["netif"] = netif

    def _find_target(self):
        name = self.params["name"]
        mac = self.params["macaddr"]
        if mac is not None:
            mac = mac.lower()
        result = [
            mapping
            for mapping in self.staticmaps
            if (name is None or mapping.findtext("cid") == name) and (mac is None or mapping.findtext("mac", "").lower() == mac)
        ]

        if len(result) == 1:
            return result[0]
        elif len(result) > 1:
            self.module.fail_json(msg="Found multiple static maps for cid {0}.".format(name or ""))
        else:
            return None

    def managed_dhcp_servers(self):
        """return the DHCP server elements whose static maps this module manages"""
        if self.dhcpd is None:
            return []
        return [e for e in self.dhcpd if e.find("enable") is not None and self._is_valid_netif(e.tag)]

    def remove_staticmap(self, dhcp_elt, staticmap_elt):
        """remove a static map element of dhcp_elt as is, without searching for it by cid or mac"""
        self.root_elt = dhcp_elt
        self.netif = dhcp_elt.tag
        self.staticmaps = dhcp_elt.findall("staticmap")
        self.target_elt = staticmap_elt
        self.obj = dict(cid=staticmap_elt.findtext("cid") or "", mac=staticmap_elt.findtext("mac") or "")
        self._remove()

    def _create_target(self):
        """create the XML target_elt"""
        return self.pfsense.new_element("staticmap")

    def _copy_and_add_target(self):
        """populate the XML target_elt"""
        # pfsense_aggregate runs many mappings with the same diff: a new mapping has no previous state
        self.diff["before"] = {}
        super(PFSenseDHCPStaticModule, self)._copy_and_add_target()
        # Reset static map list
        self.staticmaps = self.root_elt.findall("staticmap")

    @staticmethod
    def _get_params_to_remove():
        """returns the list of params to remove if they are not set"""
        return ["arp_table_static_entry"]

    ##############################
    # Logging
    #
    def _get_obj_name(self):
        """return obj's name"""
        if self.obj:
            return "'{0}'".format(self.obj["cid"] or self.obj["mac"])
        return "'{0}'".format(self.params["name"] or (self.params["macaddr"] or "").lower())

    def _log_fields(self, before=None):
        """generate pseudo-CLI command fields parameters to create an obj"""
        values = ""
        if before is None:
            values += self.format_cli_field(self.obj, "mac", fname="macaddr", default="")
            values += self.format_cli_field(self.params, "ipaddr")
            values += self.format_cli_field(self.params, "hostname")
            values += self.format_cli_field(self.params, "descr")
            values += self.format_cli_field(self.obj, "earlydnsregpolicy")
            values += self.format_cli_field(self.params, "arp_table_static_entry", fvalue=self.fvalue_bool, default=False)
            values += self.format_cli_field(self.obj, "custom_kea_config", fvalue=fvalue_custom_kea_config)
        else:
            # The options added in 0.8.0 may be left out of obj: compare the stored values
            after = self.diff["after"]
            values += self.format_updated_cli_field(self.obj, before, "mac", fname="macaddr", add_comma=(values))
            values += self.format_updated_cli_field(self.obj, before, "ipaddr", add_comma=(values))
            values += self.format_updated_cli_field(self.obj, before, "hostname", add_comma=(values))
            values += self.format_updated_cli_field(self.obj, before, "descr", add_comma=(values))
            values += self.format_updated_cli_field(after, before, "earlydnsregpolicy", add_comma=(values))
            values += self.format_updated_cli_field(self.obj, before, "arp_table_static_entry", fvalue=self.fvalue_bool, add_comma=(values))
            values += self.format_updated_cli_field(after, before, "custom_kea_config", fvalue=fvalue_custom_kea_config, add_comma=(values))
        return values

    def _log_fields_delete(self):
        """generate pseudo-CLI command fields parameters to delete an obj"""
        return " on '{0}'".format(self.netif)

    ##############################
    # run
    #
    def get_update_cmds(self):
        """build and return php commands to reload the DHCP server, and the DNS Resolver when the static mappings it
        registers early changed, as the Apply button of the web GUI does"""
        if self.dns_changed:
            return DHCP_DNS_APPLY_PHP
        return """
            require_once("util.inc");
            require_once("services.inc");
            $retvaldhcp = services_dhcpd_configure();
            if ($retvaldhcp == 0) {
              clear_subsystem_dirty('dhcpd');
            }"""

    def _update(self):
        """make the target pfsense reload"""
        return self.pfsense.phpshell(self.get_update_cmds())

    def _note_dns_change(self, before, after):
        """with Kea, the DNS Resolver gets the static mappings to register early as host entries"""
        is_kea, kea, domain = kea_dns_context(self.pfsense)
        if not is_kea:
            return
        server = dict((field, self.root_elt.findtext(field)) for field in ("domain", "earlydnsregpolicy"))
        if early_dns_entry(kea, server, before, domain) != early_dns_entry(kea, server, after, domain):
            self.dns_changed = True

    def _pre_remove_target_elt(self):
        self.diff["after"] = {}
        if self.target_elt is not None:
            self.diff["before"] = self.pfsense.element_to_dict(self.target_elt)
            self._note_dns_change(self.diff["before"], None)

            self.staticmaps.remove(self.target_elt)
        else:
            self.diff["before"] = {}

    def _run_post(self):
        if self.params.get("state", "present") == "present" and self.result["changed"]:
            self._note_dns_change(self.diff["before"], self.diff["after"])
