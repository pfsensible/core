#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Romain Tiennot
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: pfsense_snmp

short_description: Manage the SNMP daemon settings

version_added: "0.8.0"

description:
  - Manage Services > SNMP, the settings of the SNMP daemon (bsnmpd).
  - Omitted options preserve existing settings.
  - A setting the page never saved gets the value the page shows, as a save of the page stores it. This is V(161) for O(pollport),
    V(162) for O(trapserverport), the modules V(mibii), V(netgraph), V(pf), V(hostres), V(ucd) and V(regex), V(inet4) for
    O(ipprotocol) and V(all) for O(bindip). Without O(bindip), pfSense starts the daemon but does not listen for polling at all.
  - Each change restarts the daemon as the page does, with the function services_snmpd_configure() of pfSense.
  - The daemon cannot read O(syslocation), O(syscontact), O(rocommunity) and O(trapstring) when they hold a character that is not
    printable ASCII, a hash sign, a double quote, a dollar sign or a backslash. The module refuses these characters when the daemon
    is enabled, or the traps for O(trapstring), as the page refuses the hash sign.

notes:
  - The high availability sync does not copy these settings, so set them on each node.

options:
  enable:
    description:
      - Enable the SNMP daemon.
      - The daemon needs O(rocommunity) and O(pollport).
    type: bool
  pollport:
    description: UDP port the daemon listens on for polling, from 1 to 65535.
    type: int
  syslocation:
    description: System location, returned as C(sysLocation).
    type: str
  syscontact:
    description: System contact, returned as C(sysContact).
    type: str
  rocommunity:
    description:
      - Read community string. It is required when the daemon is enabled.
      - The diff and the commands show a placeholder instead of the stored community.
    type: str
  trapenable:
    description:
      - Send SNMP traps.
      - The traps need O(trapserver), O(trapserverport) and O(trapstring).
    type: bool
  trapserver:
    description:
      - IPv4 address or host name of the trap server.
      - The daemon resolves a host name to an IPv4 address when it starts, and does not start when the name does not resolve.
    type: str
  trapserverport:
    description: UDP port of the trap server, from 1 to 65535.
    type: int
  trapstring:
    description:
      - Community string of the traps.
      - The diff and the commands show a placeholder instead of the stored string.
    type: str
  modules:
    description:
      - SNMP modules the daemon loads. The modules left out are disabled.
      - V(hostres) requires V(mibii), as the page forces.
      - The page has no check box for V(bridge), so a save of the page disables it.
    type: list
    elements: str
    choices: [mibii, netgraph, pf, hostres, bridge, ucd, regex]
  ipprotocol:
    description: Internet protocol the daemon listens on, IPv4 (V(inet4)), IPv6 (V(inet6)) or both (V(inet46)).
    type: str
    choices: [inet4, inet6, inet46]
  bindip:
    description:
      - What the daemon listens on, V(all) or a list of entries of the page's list.
      - An entry is an interface by its internal name or its description, an IP alias or CARP virtual IP by its address, its
        description, or its address followed by its description in brackets, V(lo0), or the IPv6 link-local address of an interface
        as the page lists it, for example C(LAN IPv6 Link-Local).
      - The internal names of the entries are tried first, then their descriptions, ignoring case. The page's list only holds the
        enabled interfaces, so V(wan) is the interface with the description WAN when the interface wan is disabled. A
        description that several entries have is refused.
      - The module checks that each entry exists, since pfSense silently skips an unknown entry.
      - V(all) cannot be combined with other entries, since pfSense then ignores it.
      - pfSense skips an entry with no address in O(ipprotocol), and listens on all addresses when no entry is left.
    type: list
    elements: str

author: Romain Tiennot (@RomainTie)
"""

EXAMPLES = r"""
- name: Answer SNMP polls on the LAN
  pfsensible.core.pfsense_snmp:
    enable: true
    rocommunity: "{{ vault_snmp_community }}"
    syslocation: Rack 2, Paris
    syscontact: noc@example.com
    modules: [mibii, netgraph, pf, hostres, ucd, regex]
    ipprotocol: inet4
    bindip: [lan]

- name: Send traps to a trap server
  pfsensible.core.pfsense_snmp:
    trapenable: true
    trapserver: 192.0.2.10
    trapserverport: 162
    trapstring: "{{ vault_snmp_trap_community }}"

- name: Turn the SNMP daemon off
  pfsensible.core.pfsense_snmp:
    enable: false
"""

RETURN = r"""
commands:
    description: Pseudo-CLI commands describing configuration changes.
    returned: always
    type: list
    elements: str
    sample: ["update snmp snmpd set syscontact='noc@example.com', bindip='lan'"]
"""

import re

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.core.plugins.module_utils.module_config_base import PFSenseModuleConfigBase

# The SNMP modules, in the order of the page
MODULES = ["mibii", "netgraph", "pf", "hostres", "bridge", "ucd", "regex"]

SNMP_ARGUMENT_SPEC = dict(
    enable=dict(type="bool"),
    pollport=dict(type="int"),
    syslocation=dict(type="str"),
    syscontact=dict(type="str"),
    rocommunity=dict(type="str", no_log=True),
    trapenable=dict(type="bool"),
    trapserver=dict(type="str"),
    trapserverport=dict(type="int"),
    trapstring=dict(type="str", no_log=True),
    modules=dict(type="list", elements="str", choices=MODULES),
    ipprotocol=dict(type="str", choices=["inet4", "inet6", "inet46"]),
    bindip=dict(type="list", elements="str"),
)

# What the page sets when <snmpd> does not exist
SNMP_INIT = dict(rocommunity="public", pollport="161")

# What a save of the page stores for a setting it never saved: the value its form shows. The page initializes the
# modules with bridge too, but has no check box for it.
SNMP_FORM_DEFAULTS = dict(
    modules=dict((module, "") for module in MODULES if module != "bridge"),
    pollport="161",
    syslocation="",
    syscontact="",
    rocommunity="",
    trapserver="",
    trapserverport="162",
    trapstring="",
    ipprotocol="inet4",
    bindip="all",
)

# The fields of <snmpd>, in the order of the page
FIELDS = ["enable", "pollport", "syslocation", "syscontact", "rocommunity", "trapenable", "trapserver", "trapserverport", "trapstring", "modules"]
FIELDS += ["ipprotocol", "bindip"]
BOOL_FIELDS = ["enable", "trapenable"]
SECRET_FIELDS = ["rocommunity", "trapstring"]
# The page no longer shows the write community, but an old configuration may still hold it
DIFF_SECRET_FIELDS = SECRET_FIELDS + ["rwcommunity"]

# services_snmpd_configure() writes these between double quotes in snmpd.conf. bsnmpd refuses its configuration when a string
# holds a character that is not printable ASCII (tab aside), and reads a double quote as the end of the string and a backslash
# as the start of an escape sequence. It also reads a dollar sign as the start of a macro, even inside a string, and refuses
# the configuration when it is not followed by a defined macro.
QUOTED_TEXT = re.compile(r"[\t !%-\[\]-~]*")

# The entries of the page's bind list
LISTEN_IPS_PHP_COMMAND = """require_once("interfaces.inc");
echo json_encode(get_possible_listen_ips(true));
"""

# What the Save button of the page does
SNMP_PHP_COMMAND = """require_once("services.inc");
$retval = services_snmpd_configure();
if ($retval != 0) exit(1);
"""

REDACTED = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"
REDACTED_PREVIOUS = "(previous value)"


def validate_port(name):
    def validate(self, port):
        if not 1 <= port <= 65535:
            raise ValueError("{0} must be between 1 and 65535".format(name))

    return validate


def validate_modules(self, modules):
    if "hostres" in modules and "mibii" not in modules:
        raise ValueError("modules: hostres requires mibii, as the page forces")


def p2o_modules(self, name, params, obj):
    current = obj.get(name)
    # The page only sets the modules it knows
    modules = dict((module, value) for module, value in current.items() if module not in MODULES) if isinstance(current, dict) else dict()
    modules.update((module, "") for module in MODULES if module in params[name])
    if modules:
        obj[name] = modules
    else:
        # The page saves the section without modules as an empty element
        obj[name] = current if isinstance(current, str) else ""


def p2o_bindip(self, name, params, obj):
    obj[name] = self._bindip(params[name], obj.get(name))


SNMP_ARG_ROUTE = dict(
    pollport=dict(validate=validate_port("pollport")),
    trapserverport=dict(validate=validate_port("trapserverport")),
    modules=dict(parse=p2o_modules, validate=validate_modules),
    bindip=dict(parse=p2o_bindip),
)


class PFSenseSNMPModule(PFSenseModuleConfigBase):
    """module managing the SNMP daemon settings"""

    ##############################
    # unit tests
    #
    # Must be class method for unit test usage
    @staticmethod
    def get_argument_spec():
        """return argument spec"""
        return SNMP_ARGUMENT_SPEC

    def __init__(self, module, pfsense=None):
        super(PFSenseSNMPModule, self).__init__(
            module,
            pfsense,
            name="pfsense_snmp",
            root="pfsense",
            node="snmpd",
            arg_route=SNMP_ARG_ROUTE,
            bool_style="absent/present",
        )
        self.listen_ips = None

    ##############################
    # params processing
    #
    def _listen_ips(self):
        """the entries of the page's bind list, by internal name, read once"""
        if self.listen_ips is None:
            listen_ips = self.pfsense.php(LISTEN_IPS_PHP_COMMAND)
            # PHP encodes an empty array as a JSON list
            self.listen_ips = listen_ips if isinstance(listen_ips, dict) else dict()
        return self.listen_ips

    def _listen_key(self, value):
        """the internal name of a bind entry, given by its internal name or as the page lists it"""
        lower = value.lower()
        if lower == "all":
            return "all"
        listen_ips = self._listen_ips()
        for key in listen_ips:
            if key.lower() == lower:
                return key

        matches = []
        for key, descr in listen_ips.items():
            descr = descr.lower()
            # The page lists a virtual IP as its address, followed by its description in brackets when it has one
            if descr == lower or (key.startswith("_vip") and (descr.startswith(lower + " (") or descr.endswith(" (" + lower + ")"))):
                matches.append(key)
        if len(matches) > 1:
            self.module.fail_json(msg="bindip: '{0}' matches several entries ({1}). Use the internal name.".format(value, ", ".join(matches)))
        if not matches:
            self.module.fail_json(msg="bindip: '{0}' is not an interface, a virtual IP or lo0 of this firewall".format(value))
        return matches[0]

    def _bindip(self, values, current):
        """bindip as the page stores it"""
        if not values:
            self.module.fail_json(msg="bindip needs at least one entry. Use all to listen on all addresses.")
        keys = []
        for value in values:
            key = self._listen_key(value)
            if key not in keys:
                keys.append(key)
        if "all" in keys:
            if len(keys) > 1:
                self.module.fail_json(msg="bindip: all cannot be combined with other entries, since pfSense then ignores it")
            return "all"

        # The page stores the entries in the order it lists them. The same entries stored in another order work the same.
        if isinstance(current, str) and sorted(current.split(",")) == sorted(keys):
            return current
        order = list(self._listen_ips())
        return ",".join(sorted(keys, key=order.index))

    def _check_text(self, obj, field):
        value = obj.get(field) or ""
        if "#" in value:
            # bsnmpd reads the rest of the line as a comment
            self.module.fail_json(msg="Invalid character '#' in {0}".format(field))
        if not QUOTED_TEXT.fullmatch(value):
            self.module.fail_json(msg="Invalid character in {0}: snmpd only reads printable ASCII characters, without '\"', '$' and '\\'".format(field))

    def _check(self, obj):
        """the checks of the page, on the settings it would post"""
        if "enable" in obj:
            for field in ("syslocation", "syscontact", "rocommunity"):
                self._check_text(obj, field)
            for field in ("rocommunity", "pollport"):
                if not obj.get(field):
                    self.module.fail_json(msg="{0} is required when the SNMP daemon is enabled".format(field))
        if "trapenable" in obj:
            self._check_text(obj, "trapstring")
            for field in ("trapserver", "trapserverport", "trapstring"):
                if not obj.get(field):
                    self.module.fail_json(msg="{0} is required when SNMP traps are enabled".format(field))
            # bsnmpd reads the trap server as a host: letters, digits, dots and dashes
            if not re.fullmatch(r"[A-Za-z0-9.-]+", obj["trapserver"]):
                self.module.fail_json(msg="trapserver must be an IPv4 address or a host name")

    def _params_to_obj(self):
        """return a dict from module params"""
        snmpd = self.pfsense.get_element(self.node, root_elt=self.root_elt)
        obj = self.pfsense.element_to_dict(snmpd) if snmpd is not None else dict(SNMP_INIT)
        for field, value in SNMP_FORM_DEFAULTS.items():
            if field not in obj:
                obj[field] = dict(value) if isinstance(value, dict) else value
        self._convert_params(obj)
        self._check(obj)
        return obj

    def run(self, params):
        if any(value is not None for value in params.values()):
            super(PFSenseSNMPModule, self).run(params)

    def _run_post(self):
        # Ansible only hides the strings given to this task: hide the stored ones too, and give the previous string another
        # placeholder so that the diff still shows a change
        before, after = self.diff["before"], self.diff["after"]
        for field in DIFF_SECRET_FIELDS:
            if before.get(field):
                before[field] = REDACTED_PREVIOUS if after.get(field) and after[field] != before[field] else REDACTED
            if after.get(field):
                after[field] = REDACTED

    ##############################
    # run
    #
    def _update(self):
        """restart the daemon, as the page does"""
        return self.pfsense.phpshell(SNMP_PHP_COMMAND)

    ##############################
    # Logging
    #
    @staticmethod
    def _get_obj_name():
        """return obj's name"""
        return "snmpd"

    @staticmethod
    def _log_value(values, field):
        if field in BOOL_FIELDS:
            return "True" if field in values else "False"
        value = values.get(field)
        if field == "modules":
            modules = value if isinstance(value, dict) else dict()
            value = ",".join(module for module in MODULES if module in modules)
        if value is None:
            return "none"
        if field in SECRET_FIELDS and value:
            value = REDACTED
        return "'{0}'".format(value.replace("'", "\\'"))

    def _log_fields(self, before=None):
        """generate pseudo-CLI command fields parameters"""
        if before is None:
            before = dict()
        after = self.diff["after"]
        fields = []
        for field in FIELDS:
            if field in SECRET_FIELDS:
                differs = before.get(field) != after.get(field)
            else:
                differs = self._log_value(before, field) != self._log_value(after, field)
            if differs:
                fields.append("{0}={1}".format(field, self._log_value(after, field)))
        return ", ".join(fields)


def main():
    module = AnsibleModule(argument_spec=SNMP_ARGUMENT_SPEC, supports_check_mode=True)

    pfmodule = PFSenseSNMPModule(module)
    # Pass params for testing framework
    pfmodule.run(module.params)
    pfmodule.commit_changes()


if __name__ == "__main__":
    main()
