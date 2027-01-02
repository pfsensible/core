#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Romain Tiennot
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: pfsense_log_file_settings

short_description: Manage the settings of a single log

version_added: "0.8.0"

description:
  - Manage the settings of a single log, which the Manage Log panel of its page under Status > System Logs sets. They override
    the general logging options of M(pfsensible.core.pfsense_log_settings) for this log. pfSense stores them in
    C(syslog/<name>_settings).
  - Omitted options preserve existing settings. V(general) or V(-1) removes a setting, and the log uses the general one again.
    O(state=absent) removes them all, and with O(name=all) the settings of every log.
  - As the Save button of the panel does, syslogd is restarted when O(logfilesize) or O(rotatecount) change, so that the log
    rotation uses them.

notes:
  - pfSense uses O(logfilesize) and O(rotatecount) only for the logs that syslogd writes, not for V(dmesg.boot), V(utx) and
    V(userlog). The panel stores them for these logs all the same.

options:
  name:
    description:
      - The log, as the C(logfile) argument of its page names it.
      - For example V(ipsec) for the IPsec tab, V(filter) for the Firewall tab, V(system) for System > General, V(auth) for
        Authentication > General, and V(vpn), V(poes) and V(l2tps) for the PPPoE/L2TP Server tab.
      - With O(state=present), one of the logs whose page has the panel in pfSense CE, V(system), V(filter), V(dhcpd), V(auth),
        V(portalauth), V(ipsec), V(ppp), V(vpn), V(poes), V(l2tps), V(openvpn), V(ntpd), V(gateways), V(routing), V(resolver),
        V(wireless), V(nginx), V(dmesg.boot), V(utx) or V(userlog).
      - With O(state=absent), any log name made of lowercase letters, digits, V(.), V(_) and V(-), so that settings stored for
        another log, for example by pfSense Plus or by an older version, can be removed too.
      - V(all), with O(state=absent), removes the settings of every log, each C(syslog/<name>_settings) element.
    required: true
    type: str
  state:
    description: State in which to leave the settings of the log.
    default: present
    choices: ['present', 'absent']
    type: str
  cronorder:
    description:
      - Show the entries in forward order (newest at the bottom) or in reverse order (newest at the top).
      - V(general) removes it, and the log uses O(pfsensible.core.pfsense_log_settings#module:reverse).
    type: str
    choices: [forward, reverse, general]
  nentries:
    description:
      - Number of entries the page shows, from 5 to 2000. It does not change how many entries the log keeps.
      - V(-1) removes it, and the log uses O(pfsensible.core.pfsense_log_settings#module:nentries).
    type: int
  logfilesize:
    description:
      - Size in bytes at which the log is rotated, from 100000 to 2147483647.
      - V(-1) removes it, and the log uses O(pfsensible.core.pfsense_log_settings#module:logfilesize).
    type: int
  rotatecount:
    description:
      - Number of rotated log files to keep, from 0 to 99.
      - V(-1) removes it, and the log uses O(pfsensible.core.pfsense_log_settings#module:rotatecount).
    type: int
  format:
    description:
      - Show the entries formatted, or raw as the service writes them.
      - V(general) removes it, and the log uses O(pfsensible.core.pfsense_log_settings#module:rawfilter).
    type: str
    choices: [formatted, raw, general]

author: Romain Tiennot (@RomainTie)
"""

EXAMPLES = r"""
- name: Show the 2000 newest IPsec log entries at the top
  pfsensible.core.pfsense_log_file_settings:
    name: ipsec
    nentries: 2000
    cronorder: reverse

- name: Keep 30 firewall log files of 10 MB
  pfsensible.core.pfsense_log_file_settings:
    name: filter
    logfilesize: 10485760
    rotatecount: 30

- name: Show the IPsec log in the order of the general logging options
  pfsensible.core.pfsense_log_file_settings:
    name: ipsec
    cronorder: general

- name: Make the IPsec log use the general logging options again
  pfsensible.core.pfsense_log_file_settings:
    name: ipsec
    state: absent

- name: Make every log use the general logging options
  pfsensible.core.pfsense_log_file_settings:
    name: all
    state: absent
"""

RETURN = r"""
commands:
    description: Pseudo-CLI commands describing configuration changes.
    returned: always
    type: list
    elements: str
    sample: ["create log_file_settings 'ipsec', cronorder='reverse', nentries='2000'", "delete log_file_settings 'ipsec'"]
"""

import re

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.core.plugins.module_utils.module_base import PFSenseModuleBase

# The logs with a Manage Log panel, which state=present accepts: status_logs.php, status_logs_filter.php and status_logs_vpn.php
LOG_NAMES = [
    "system",
    "filter",
    "dhcpd",
    "auth",
    "portalauth",
    "ipsec",
    "ppp",
    "vpn",
    "poes",
    "l2tps",
    "openvpn",
    "ntpd",
    "gateways",
    "routing",
    "resolver",
    "wireless",
    "nginx",
    "dmesg.boot",
    "utx",
    "userlog",
]

# Any log name, which state=absent accepts: pfSense Plus can have other log pages, and an older version other logs
# (upgrade_config.inc removes syslog/relayd_settings, of the load balancer log)
LOG_NAME_RE = re.compile(r"[a-z0-9._-]+")

# The element holding the settings of a log in <syslog>, as status_logs_common.inc names it
SETTINGS_TAG_RE = re.compile(r"({0})_settings".format(LOG_NAME_RE.pattern))

# The name that removes the settings of every log, with state=absent
ALL = "all"

# The fields of the panel, in the order the page stores them
LOG_FILE_SETTINGS_ARGUMENT_SPEC = dict(
    name=dict(required=True, type="str"),
    state=dict(type="str", default="present", choices=["present", "absent"]),
    cronorder=dict(type="str", choices=["forward", "reverse", "general"]),
    nentries=dict(type="int"),
    logfilesize=dict(type="int"),
    rotatecount=dict(type="int"),
    format=dict(type="str", choices=["formatted", "raw", "general"]),
)

FIELDS = ["cronorder", "nentries", "logfilesize", "rotatecount", "format"]

# The value of each option that removes the field, so that the log uses the general logging options
GENERAL = dict(cronorder="general", nentries=-1, logfilesize=-1, rotatecount=-1, format="general")

# The checks of the panel (manage_log_code() of status_logs_common.inc): option, minimum, maximum
RANGES = [("nentries", 5, 2000), ("logfilesize", 100000, 2**31 - 1), ("rotatecount", 0, 99)]

# The fields after which the panel restarts syslogd, which writes the log rotation configuration
ROTATION_FIELDS = ["logfilesize", "rotatecount"]

SYSLOGD_PHP_COMMAND = """
require_once("syslog.inc");
$retval = system_syslogd_start();
if ($retval != 0) exit(1);
"""


class PFSenseLogFileSettingsModule(PFSenseModuleBase):
    """module managing the settings of a single log"""

    ##############################
    # unit tests
    #
    # Must be class method for unit test usage
    @staticmethod
    def get_argument_spec():
        """return argument spec"""
        return LOG_FILE_SETTINGS_ARGUMENT_SPEC

    def __init__(self, module, pfsense=None):
        super(PFSenseLogFileSettingsModule, self).__init__(module, pfsense, name="pfsense_log_file_settings", root="syslog", create_root=True, key="name")

    ##############################
    # params processing
    #
    def _validate_params(self):
        """do the checks of the panel"""
        name = self.params["name"]
        if self.params["state"] == "absent":
            if not LOG_NAME_RE.fullmatch(name):
                self.module.fail_json(msg="name must be a log name made of lowercase letters, digits, '.', '_' and '-', got: {0}".format(name))
            return

        if name not in LOG_NAMES:
            self.module.fail_json(msg="name must be one of: {0}, got: {1}. Any log name is accepted with state=absent".format(", ".join(LOG_NAMES), name))

        for param, minimum, maximum in RANGES:
            value = self.params.get(param)
            if value is not None and value != GENERAL[param] and not minimum <= value <= maximum:
                self.module.fail_json(msg="{0} must be an integer from {1} to {2}, or -1 to use the general setting".format(param, minimum, maximum))

    def _params_to_obj(self):
        """return the fields to store"""
        obj = dict()
        if self.params["state"] == "present":
            for field in FIELDS:
                value = self.params.get(field)
                if value is not None and value != GENERAL[field]:
                    obj[field] = str(value)
        return obj

    def _get_params_to_remove(self):
        """returns the fields to remove, so that the log uses the general setting"""
        return [field for field in FIELDS if self.params.get(field) == GENERAL[field]]

    ##############################
    # XML processing
    #
    def _tag(self):
        """the element of the log in <syslog>"""
        return "{0}_settings".format(self.params["name"])

    def _find_target(self):
        """find the XML target_elt"""
        # The tag can hold a dot (dmesg.boot_settings): compare it, rather than build a path
        for elt in self.root_elt:
            if elt.tag == self._tag():
                return elt
        return None

    def _create_target(self):
        """create the XML target_elt"""
        return self.pfsense.new_element(self._tag())

    @staticmethod
    def _log_name(elt):
        """the log whose settings an element of <syslog> holds, or None for the general logging options"""
        match = SETTINGS_TAG_RE.fullmatch(elt.tag)
        return match.group(1) if match else None

    ##############################
    # run
    #
    def _remove(self):
        """delete the settings of the log, or of every log with name all"""
        if self.params["name"] != ALL:
            super(PFSenseLogFileSettingsModule, self)._remove()
            return

        names = list()
        for elt in list(self.root_elt):
            name = self._log_name(elt)
            if name is not None:
                self.diff["before"][name] = self.pfsense.element_to_dict(elt)
                self.result["commands"].append("delete {0} '{1}'".format(self._get_module_name(True), name))
                self.root_elt.remove(elt)
                names.append("'{0}'".format(name))

        if names:
            self.result["changed"] = True
            self.change_descr = "ansible {0} removed {1}".format(self._get_module_name(), ", ".join(names))

    def _update(self):
        """restart syslogd when the log rotation changed, as the panel does"""
        if self.params["name"] == ALL:
            # The settings of each removed log, by log name
            changes = [(before, dict()) for before in self.diff["before"].values()]
        else:
            changes = [(self.diff["before"], self.diff["after"])]
        if any(before.get(field) != after.get(field) for before, after in changes for field in ROTATION_FIELDS):
            return self.pfsense.phpshell(SYSLOGD_PHP_COMMAND, debug=False)
        return (0, "", "")

    ##############################
    # Logging
    #
    def _get_obj_name(self):
        """return obj's name"""
        return "'{0}'".format(self.params["name"])


def main():
    module = AnsibleModule(argument_spec=LOG_FILE_SETTINGS_ARGUMENT_SPEC, supports_check_mode=True)

    pfmodule = PFSenseLogFileSettingsModule(module)
    # Pass params for testing framework
    pfmodule.run(module.params)
    pfmodule.commit_changes()


if __name__ == "__main__":
    main()
