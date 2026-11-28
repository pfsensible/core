# Copyright: (c) 2026, Romain Tiennot
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from unittest.mock import call, patch

from parameterized import parameterized

from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args
from ansible_collections.pfsensible.core.plugins.modules import pfsense_package

from .pfsense_module import TestPFSenseModule

PKG = "pfSense-pkg-zabbix-agent74"
QUERY = call([pfsense_package.PKG_STATIC, "info", "-e", PKG])
INSTALL = call([pfsense_package.PFSENSE_UPGRADE, "-y", "-i", PKG])
REMOVE = call([pfsense_package.PFSENSE_UPGRADE, "-y", "-r", PKG])
INSTALL_OUTPUT = ">>> Installing pfSense-pkg-zabbix-agent74...\n[1/2] Installing zabbix74-agent-7.4.1...\n"
LOCKED = "pkg-static: Cannot get a read lock on a database, it is locked by another process\n"


class TestPFSensePackageModule(TestPFSenseModule):
    module = pfsense_package

    def setUp(self):
        super(TestPFSensePackageModule, self).setUp()
        self.installed = set()
        self.upgrade_result = (0, INSTALL_OUTPUT, "")
        self.upgrade_works = True
        self.query_result = None
        mock_run_command = patch("ansible.module_utils.basic.AnsibleModule.run_command", side_effect=self.firewall)
        self.run_command = mock_run_command.start()
        self.addCleanup(mock_run_command.stop)

    def firewall(self, args, **kwargs):
        """act as pkg-static and pfSense-upgrade on a firewall with the packages of self.installed"""
        if args[:3] == [pfsense_package.PKG_STATIC, "info", "-e"]:
            if self.query_result is not None:
                return self.query_result
            return (0 if args[3] in self.installed else 1, "", "")
        if args[:2] == [pfsense_package.PFSENSE_UPGRADE, "-y"]:
            if self.upgrade_result[0] == 0 and self.upgrade_works:
                if args[2] == "-i":
                    self.installed.add(args[3])
                else:
                    self.installed.discard(args[3])
            return self.upgrade_result
        raise AssertionError("unexpected command {0}".format(args))

    def run_module(self, changed=False, **params):
        with set_module_args(dict(dict(name="zabbix-agent74"), **params)):
            return self.changed(changed)

    def fail_module(self, **params):
        with set_module_args(dict(dict(name="zabbix-agent74"), **params)):
            return self.failed()

    def test_install_when_missing(self):
        result = self.run_module(changed=True)
        self.assertEqual(result["commands"], ["install package 'zabbix-agent74'"])
        self.assertEqual(result["diff"], dict(before=dict(state="absent"), after=dict(state="present")))
        self.assertEqual(result["stdout"], INSTALL_OUTPUT)
        self.assertEqual(self.run_command.call_args_list, [QUERY, INSTALL, QUERY])
        self.assertEqual(self.installed, {PKG})

    def test_no_change_when_present(self):
        self.installed.add(PKG)
        result = self.run_module()
        self.assertEqual(result["commands"], [])
        self.assertEqual(result["diff"], dict(before=dict(state="present"), after=dict(state="present")))
        self.assertEqual(result["stdout"], "")
        self.assertEqual(self.run_command.call_args_list, [QUERY])

    def test_install_in_check_mode(self):
        result = self.run_module(changed=True, _ansible_check_mode=True)
        self.assertEqual(result["commands"], ["install package 'zabbix-agent74'"])
        self.assertEqual(result["diff"], dict(before=dict(state="absent"), after=dict(state="present")))
        self.assertEqual(self.run_command.call_args_list, [QUERY])
        self.assertEqual(self.installed, set())

    def test_remove_in_check_mode(self):
        self.installed.add(PKG)
        result = self.run_module(changed=True, state="absent", _ansible_check_mode=True)
        self.assertEqual(result["commands"], ["remove package 'zabbix-agent74'"])
        self.assertEqual(self.run_command.call_args_list, [QUERY])
        self.assertEqual(self.installed, {PKG})

    def test_remove_when_present(self):
        self.installed.add(PKG)
        self.upgrade_result = (0, ">>> Removing pfSense-pkg-zabbix-agent74...\n", "")
        result = self.run_module(changed=True, state="absent")
        self.assertEqual(result["commands"], ["remove package 'zabbix-agent74'"])
        self.assertEqual(result["diff"], dict(before=dict(state="present"), after=dict(state="absent")))
        self.assertEqual(self.run_command.call_args_list, [QUERY, REMOVE, QUERY])
        self.assertEqual(self.installed, set())

    def test_no_change_when_absent(self):
        result = self.run_module(state="absent")
        self.assertEqual(result["commands"], [])
        self.assertEqual(self.run_command.call_args_list, [QUERY])

    def test_prefix_is_optional(self):
        result = self.run_module(changed=True, name=PKG)
        self.assertEqual(result["commands"], ["install package 'zabbix-agent74'"])
        self.assertEqual(self.run_command.call_args_list, [QUERY, INSTALL, QUERY])

    def test_install_failure(self):
        self.upgrade_result = (1, INSTALL_OUTPUT + "Failed to install zabbix74-agent\n", "")
        result = self.fail_module()
        self.assertEqual(
            result["msg"],
            "pfSense-upgrade could not install package zabbix-agent74 (returned 1): >>> Installing pfSense-pkg-zabbix-agent74... "
            "[1/2] Installing zabbix74-agent-7.4.1... Failed to install zabbix74-agent",
        )
        self.assertEqual(result["rc"], 1)
        self.assertFalse(result["changed"])
        self.assertEqual(result["stdout"], self.upgrade_result[1])
        self.assertEqual(self.run_command.call_args_list, [QUERY, INSTALL, QUERY])

    def test_another_instance_running(self):
        self.upgrade_result = (75, "Another instance is already running... Aborting!\n", "")
        result = self.fail_module()
        self.assertEqual(
            result["msg"], "pfSense-upgrade could not install package zabbix-agent74 (returned 75): Another instance is already running... Aborting!"
        )
        self.assertEqual(result["rc"], 75)

    def test_remove_failure_without_output(self):
        self.installed.add(PKG)
        self.upgrade_result = (1, "", "")
        result = self.fail_module(state="absent")
        self.assertEqual(result["msg"], "pfSense-upgrade could not remove package zabbix-agent74 (returned 1): no output, see the system log")
        self.assertFalse(result["changed"])
        self.assertEqual(self.installed, {PKG})

    def test_install_stops_without_error(self):
        self.upgrade_result = (0, "Aborted due to block_external_services flag\n", "")
        self.upgrade_works = False
        result = self.fail_module()
        self.assertEqual(result["msg"], "pfSense-upgrade did not install package zabbix-agent74: Aborted due to block_external_services flag")
        self.assertFalse(result["changed"])
        self.assertEqual(result["diff"]["after"], dict(state="absent"))

    @parameterized.expand(
        [
            [(1, "", LOCKED), "Unable to read the package database for {0} (pkg-static returned 1): {1}".format(PKG, LOCKED.strip())],
            [(74, "", ""), "Unable to read the package database for {0} (pkg-static returned 74)".format(PKG)],
        ]
    )
    def test_unreadable_database(self, query_result, msg):
        self.query_result = query_result
        result = self.fail_module()
        self.assertEqual(result["msg"], msg)
        self.assertEqual(result["rc"], query_result[0])
        self.assertFalse(result["changed"])
        self.assertEqual(result["stdout"], "")
        self.assertEqual(self.run_command.call_args_list, [QUERY])

    def test_unreadable_database_after_install(self):
        def lock_after_upgrade(args, **kwargs):
            result = self.firewall(args, **kwargs)
            if args[0] == pfsense_package.PFSENSE_UPGRADE:
                self.query_result = (1, "", LOCKED)
            return result

        self.run_command.side_effect = lock_after_upgrade
        result = self.fail_module()
        self.assertTrue(result["msg"].startswith("Unable to read the package database for {0}".format(PKG)))
        self.assertTrue(result["changed"])
        self.assertEqual(result["commands"], ["install package 'zabbix-agent74'"])
        self.assertEqual(result["stdout"], INSTALL_OUTPUT)
        self.assertEqual(self.run_command.call_args_list, [QUERY, INSTALL, QUERY])

    @parameterized.expand([[""], ["pfSense-pkg-"], ["zabbix agent"], ["zabbix;reboot"], ["../zabbix"], ["zabbix*"], ["zabbix\n"]])
    def test_invalid_name(self, name):
        result = self.fail_module(name=name)
        self.assertTrue(result["msg"].startswith("Invalid package name {0}:".format(repr(name))), result["msg"])
        self.run_command.assert_not_called()
