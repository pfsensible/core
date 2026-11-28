#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Romain Tiennot
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: pfsense_package

short_description: Install or remove pfSense packages

version_added: "0.8.0"

description:
  - Install or remove a package of System > Package Manager.
  - The module runs C(pfSense-upgrade), as the Package Manager does. The package's own install and removal steps run, for example
    its registration in C(config.xml).
  - The package database tells whether a package is installed (C(pkg-static info -e)), as pfSense checks it.
  - Use it before the modules that configure a package, for example M(pfsensible.core.pfsense_shellcmd).

options:
  name:
    description:
      - Name of the package, as the Package Manager shows it. For example C(zabbix-agent74), C(freeradius3) or C(frr).
      - The name is case sensitive (C(Shellcmd), C(Service_Watchdog)). The C(pfSense-pkg-) prefix is optional.
    required: true
    type: str
  state:
    description: Whether the package should be installed or removed.
    default: present
    choices: ['present', 'absent']
    type: str

attributes:
  check_mode:
    description: The module reads the package database, and reports the change without running C(pfSense-upgrade).
    support: full
  diff_mode:
    description: The diff tells whether the package was installed before and after the task.
    support: full

notes:
  - The module does not upgrade an installed package and cannot pin a version. It installs the version offered by the repository of the
    firewall's update branch. Upgrade packages with the Package Manager.
  - Installing a package needs access to the package repository. C(pfSense-upgrade) refuses to install packages when the repository
    has a newer PHP or OS major version, until the system is upgraded.
  - Removing a package keeps the settings that the package does not remove itself, as with the Package Manager.

author: Romain Tiennot (@RomainTie)
"""

EXAMPLES = r"""
- name: Install the Zabbix agent package
  pfsensible.core.pfsense_package:
    name: zabbix-agent74

- name: Install the FreeRADIUS and FRR packages
  pfsensible.core.pfsense_package:
    name: "{{ item }}"
  loop:
    - freeradius3
    - frr

- name: Remove the Shellcmd package
  pfsensible.core.pfsense_package:
    name: Shellcmd
    state: absent
"""

RETURN = r"""
commands:
  description: The package actions done, or that check mode would do.
  returned: always
  type: list
  elements: str
  sample: ["install package 'zabbix-agent74'"]
stdout:
  description: Output of C(pfSense-upgrade). Empty when it did not run.
  returned: always
  type: str
  sample: ">>> Installing pfSense-pkg-zabbix-agent74..."
stderr:
  description: Error output of C(pfSense-upgrade). Empty when it did not run.
  returned: always
  type: str
  sample: ""
rc:
  description: Return code of the command that failed, C(pfSense-upgrade) or C(pkg-static).
  returned: failure
  type: int
  sample: 1
"""

import re

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.core.plugins.module_utils.module_base import PFSenseModuleBase


PACKAGE_ARGUMENT_SPEC = dict(
    name=dict(required=True, type="str"),
    state=dict(type="str", default="present", choices=["present", "absent"]),
)

# The prefix and the characters of pkg_valid_name() in pfSense's pkg-utils.inc
PKG_PREFIX = "pfSense-pkg-"
PKG_NAME = re.compile(r"[a-zA-Z0-9._-]+")

PKG_STATIC = "/usr/local/sbin/pkg-static"

# The Package Manager runs it, and so do the installpkg and uninstallpkg playbacks of pfSsh.php. The playbacks exit with 0 even when
# it fails, and only print "Done." or "Failed.": the module runs it directly, to get its return code and its output.
PFSENSE_UPGRADE = "/usr/local/sbin/pfSense-upgrade"


class PFSensePackageModule(PFSenseModuleBase):
    """module installing and removing pfSense packages"""

    ##############################
    # unit tests
    #
    # Must be class method for unit test usage
    @staticmethod
    def get_argument_spec():
        """return argument spec"""
        return PACKAGE_ARGUMENT_SPEC

    ##############################
    # init
    #
    def __init__(self, module, pfsense=None):
        super(PFSensePackageModule, self).__init__(module, pfsense, name="pfsense_package")
        self.result["stdout"] = ""
        self.result["stderr"] = ""

    ##############################
    # package database
    #
    def _is_installed(self, pkg_name):
        """return whether the package database holds the package, as is_pkg_installed() checks it"""
        (rc, dummy, stderr) = self.module.run_command([PKG_STATIC, "info", "-e", pkg_name])
        if rc == 0:
            return True
        # pkg prints nothing for a missing package, but an error when it cannot read its database (locked by another pkg, for example)
        if rc == 1 and not stderr.strip():
            return False
        # The result keeps the output of pfSense-upgrade, when it ran before
        msg = "Unable to read the package database for {0} (pkg-static returned {1})".format(pkg_name, rc)
        if stderr.strip():
            msg += ": " + stderr.strip()
        self.module.fail_json(msg=msg, rc=rc, **self.result)

    @staticmethod
    def _output_tail(stdout, stderr):
        """return the last lines of the output, where pfSense-upgrade prints why it stopped"""
        lines = [line.strip() for line in (stdout + "\n" + stderr).splitlines() if line.strip()]
        if not lines:
            return "no output, see the system log"
        return " ".join(lines[-3:])

    ##############################
    # run
    #
    def run(self, params):
        """install or remove the package"""
        name = params["name"]
        if name.startswith(PKG_PREFIX):
            name = name.replace(PKG_PREFIX, "", 1)
        if not PKG_NAME.fullmatch(name):
            msg = "Invalid package name {0!r}: use the name that the Package Manager shows, made of letters, digits, '.', '-' and '_'."
            self.module.fail_json(msg=msg.format(params["name"]))
        pkg_name = PKG_PREFIX + name
        present = params["state"] == "present"

        installed = self._is_installed(pkg_name)
        self.diff["before"] = dict(state="present" if installed else "absent")
        self.diff["after"] = dict(state=params["state"])
        if installed == present:
            return

        action = "install" if present else "remove"
        self.result["changed"] = True
        self.result["commands"].append("{0} package '{1}'".format(action, name))
        if self.module.check_mode:
            return

        # -y answers yes to the questions of pfSense-upgrade. On an installed package, -i would upgrade it: it only runs on a missing one.
        (rc, stdout, stderr) = self.module.run_command([PFSENSE_UPGRADE, "-y", "-i" if present else "-r", pkg_name])
        self.result["stdout"] = stdout
        self.result["stderr"] = stderr

        # pfSense-upgrade can also stop without an error, when the system blocks external services for example
        now_installed = self._is_installed(pkg_name)
        self.diff["after"] = dict(state="present" if now_installed else "absent")
        self.result["changed"] = now_installed != installed
        if rc != 0:
            msg = "pfSense-upgrade could not {0} package {1} (returned {2}): {3}".format(action, name, rc, self._output_tail(stdout, stderr))
            self.module.fail_json(msg=msg, rc=rc, **self.result)
        if now_installed != present:
            msg = "pfSense-upgrade did not {0} package {1}: {2}".format(action, name, self._output_tail(stdout, stderr))
            self.module.fail_json(msg=msg, rc=rc, **self.result)

    def commit_changes(self):
        """exit the module"""
        self.module.exit_json(**self.result)


def main():
    module = AnsibleModule(argument_spec=PACKAGE_ARGUMENT_SPEC, supports_check_mode=True)

    pfmodule = PFSensePackageModule(module)
    pfmodule.run(module.params)
    pfmodule.commit_changes()


if __name__ == "__main__":
    main()
