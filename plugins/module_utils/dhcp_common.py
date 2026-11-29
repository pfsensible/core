# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Romain Tiennot
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from base64 import b64decode, b64encode
from ipaddress import IPv4Address
import json
import re

# The DNS registration policies of a DHCP server and of a static mapping, as services_dhcp.php and
# services_dhcp_edit.php store them. pfSense reads a missing or empty policy as "default".
DNSREG_POLICIES = ["default", "enable", "disable"]

# The values pfSense reads for an empty or missing DDNS client updates setting and DDNS key algorithm (services.inc).
# services_dhcp.php and services_dhcp_edit.php show these settings with the ISC backend only, and save them empty with Kea.
DDNS_EMPTY_VALUES = dict(ddnsclientupdates="allow", ddnsdomainkeyalgorithm="hmac-md5")

# The types of the custom DHCP options (Additional BOOTP/DHCP Options) of services_dhcp.php and
# services_dhcp_edit.php
NUMBEROPTION_TYPES = [
    "text",
    "string",
    "boolean",
    "unsigned integer 8",
    "unsigned integer 16",
    "unsigned integer 32",
    "signed integer 8",
    "signed integer 16",
    "signed integer 32",
    "ip-address",
]

NUMBEROPTION_SPEC = dict(
    number=dict(type="int", required=True),
    type=dict(type="str", default="text", choices=NUMBEROPTION_TYPES),
    value=dict(type="str", default=""),
)

INTEGER_RANGES = {
    "unsigned integer 8": (0, 255),
    "unsigned integer 16": (0, 65535),
    "unsigned integer 32": (0, 4294967295),
    "signed integer 8": (-128, 127),
    "signed integer 16": (-32768, 32767),
    "signed integer 32": (-2147483648, 2147483647),
}

# is_numeric() of PHP
PHP_NUMERIC_RE = re.compile(r"^\s*[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?\s*$")
# is_domain() of /etc/inc/util.inc, which is_hostname() uses
HOSTNAME_RE = re.compile(r"^(?:(?:[a-z_0-9]|[a-z_0-9][a-z_0-9\-]*[a-z_0-9])\.)*(?:[a-z_0-9]|[a-z_0-9][a-z_0-9\-]*[a-z_0-9\.])$", re.IGNORECASE)

# What the Apply button of the DHCP Server pages does (dhcp_apply_changes() of services_dhcp.inc) for the DNS
# Resolver or Forwarder: reconfiguring it also reconfigures the DHCP server
DHCP_DNS_APPLY_PHP = """
require_once("util.inc");
require_once("services.inc");
if (config_path_enabled("dnsmasq")) {
    if (services_dnsmasq_configure() == 0) {
        clear_subsystem_dirty("hosts");
        clear_subsystem_dirty("dhcpd");
    }
} elseif (config_path_enabled("unbound")) {
    if (services_unbound_configure() == 0) {
        clear_subsystem_dirty("unbound");
        clear_subsystem_dirty("hosts");
        clear_subsystem_dirty("dhcpd");
    }
} else {
    services_dhcpd_configure();
    clear_subsystem_dirty("dhcpd");
}
"""

# The same for the DHCPv6 Server pages (dhcp6_apply_changes())
DHCP6_DNS_APPLY_PHP = """
require_once("util.inc");
require_once("services.inc");
if (config_path_enabled("dnsmasq")) {
    if (services_dnsmasq_configure() == 0) {
        clear_subsystem_dirty("hosts");
        clear_subsystem_dirty("dhcpd6");
    }
} elseif (config_path_enabled("unbound")) {
    if (services_unbound_configure() == 0) {
        clear_subsystem_dirty("unbound");
        clear_subsystem_dirty("dhcpd6");
    }
} else {
    services_dhcpd_configure();
    clear_subsystem_dirty("dhcpd6");
}
"""


def keep_empty_ddns_fields(obj, stored, fields):
    """leave out of obj the fields of an existing server or mapping that are stored empty or missing, when obj gives them
    the value pfSense reads for that, so that the stored fields are kept"""
    for field in fields:
        if obj.get(field) == DDNS_EMPTY_VALUES[field] and not stored.get(field):
            del obj[field]


##############################
# Custom Kea configuration
#
def decode_custom_kea_config(stored):
    """return the JSON object of a stored custom Kea configuration, {} when it is empty, None when it cannot be read"""
    if not stored:
        return {}
    try:
        return json.loads(b64decode(stored, validate=True).decode("utf-8"))
    except ValueError:
        return None


def encode_custom_kea_config(wanted, stored):
    """return what to store for the wanted custom Kea configuration, a JSON object.

    The web GUI stores the text of the field, base64 encoded, and an empty string for an empty field. The stored text is kept
    when it already holds the wanted object, whatever its layout."""
    if not wanted:
        return ""
    current = decode_custom_kea_config(stored)
    if current is not None and json.dumps(current, sort_keys=True) == json.dumps(wanted, sort_keys=True):
        return stored
    return b64encode(json.dumps(wanted, indent=4).encode("utf-8")).decode("ascii")


def fvalue_custom_kea_config(value):
    """format a stored custom Kea configuration for the pseudo-CLI commands"""
    decoded = decode_custom_kea_config(value)
    if decoded is None:
        return value
    return json.dumps(decoded, sort_keys=True)


##############################
# Custom DHCP options (numberoptions)
#
def validate_numberoptions(options):
    """return the error the web GUI gives for the first invalid custom DHCP option, or None"""
    for option in options:
        number, kind, value = option["number"], option["type"], option["value"]
        if not 1 <= number <= 254:
            return "The DHCP option must be a number between 1 and 254."
        if kind == "text" and '"' in value:
            return "Text type cannot include quotation marks."
        if kind == "string" and not (re.fullmatch(r'"[^"]*"', value) or re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2})*", value, re.IGNORECASE)):
            return (
                'String type must be enclosed in quotes like "this" or must be a series of octets specified in hexadecimal, '
                "separated by colons, like 01:23:45:67:89:ab:cd:ef"
            )
        if kind == "boolean" and value not in ("true", "false", "on", "off"):
            return "Boolean type must be true, false, on, or off."
        if kind in INTEGER_RANGES:
            low, high = INTEGER_RANGES[kind]
            if not PHP_NUMERIC_RE.match(value) or not low <= float(value) <= high:
                bits = kind.split(" ")[-1]
                return "{0} {1}-bit integer type must be a number in the range {2} to {3}.".format(kind.split(" ")[0].capitalize(), bits, low, high)
        if kind == "ip-address" and not (is_ipv4_address(value) or is_hostname(value)):
            return "IP address or host type must be an IP address or host name."
    return None


def is_hostname(name):
    """is_hostname() of /etc/inc/util.inc: a domain name, but not a single label with a trailing dot"""
    return bool(HOSTNAME_RE.match(name)) and not (name.count(".") == 1 and name.endswith("."))


def numberoptions_to_obj(options):
    """return the numberoptions element as the web GUI stores it: an item per option, with the value base64 encoded"""
    if not options:
        return ""
    return dict(
        item=[dict(number=str(option["number"]), type=option["type"], value=b64encode(option["value"].encode("utf-8")).decode("ascii")) for option in options]
    )


def fvalue_numberoptions(value):
    """format a numberoptions element for the pseudo-CLI commands"""
    if not isinstance(value, dict):
        return value
    items = value.get("item", [])
    if isinstance(items, dict):
        items = [items]
    options = []
    for item in items:
        try:
            decoded = b64decode(item.get("value") or "", validate=True).decode("utf-8")
        except ValueError:
            decoded = item.get("value")
        number = item.get("number")
        options.append(dict(number=int(number) if (number or "").isdigit() else number, type=item.get("type"), value=decoded))
    return json.dumps(options)


##############################
# DNS registration of the Kea leases and static mappings (services_dhcp.inc)
#
def is_ipv4_address(address):
    try:
        IPv4Address(address)
    except ValueError:
        return False
    return True


def php_true(value):
    """PHP truthiness of a configuration string"""
    return bool(value) and value != "0"


def dns_registration(kea, server):
    """whether the leases of a DHCP server are registered in the DNS Resolver: kea_dnsreg_enabled_ids()"""
    if not server:
        return False
    policy = server.get("dnsregpolicy") or "default"
    return policy == "enable" or (policy == "default" and "dnsreg" in kea)


def early_dns_entry(kea, server, mapping, fallback_domain):
    """the host entry the DNS Resolver gets for a static mapping before its first lease: kea_earlydnsreg_enabled()"""
    if not (mapping and php_true(mapping.get("hostname")) and php_true(mapping.get("ipaddr"))):
        return None
    domain = fallback_domain
    if php_true(server.get("domain")):
        domain = server["domain"]
    if php_true(mapping.get("domain")):
        domain = mapping["domain"]
    policies = ["enable" if "earlydnsreg" in kea else "disable", server.get("earlydnsregpolicy") or "default", mapping.get("earlydnsregpolicy") or "default"]
    for policy in reversed(policies):
        if policy == "enable":
            return (mapping["hostname"].strip(), domain.strip(), mapping["ipaddr"].strip())
        if policy == "disable":
            return None
    return None


def early_dns_entries(kea, server, fallback_domain):
    """the host entries of the static mappings of a DHCP server"""
    if not server:
        return []
    mappings = server.get("staticmap") or []
    if isinstance(mappings, dict):
        mappings = [mappings]
    return [entry for entry in (early_dns_entry(kea, server, mapping, fallback_domain) for mapping in mappings) if entry is not None]


def kea_dns_context(pfsense):
    """return whether the Kea backend is in use, the global Kea settings and the fallback domain of the static mappings"""
    kea_elt = pfsense.get_element("kea")
    kea = pfsense.element_to_dict(kea_elt) if kea_elt is not None else {}
    domain = pfsense.config_get_path("system/domain") or "unknown.home.arpa"
    return pfsense.config_get_path("dhcpbackend") == "kea", kea, domain
