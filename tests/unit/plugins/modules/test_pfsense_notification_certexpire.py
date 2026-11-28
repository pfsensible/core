# Copyright: (c) 2026, Romain Tiennot
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import os
import xml.etree.ElementTree as ET

from parameterized import parameterized

from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args
from ansible_collections.pfsensible.core.plugins.modules import pfsense_notification_certexpire
from .pfsense_module import TestPFSenseModule

# As saved by the webGUI with its defaults
SAVED = "<certexpire><enable>enabled</enable><ignore_revoked>disabled</ignore_revoked><expiredays>27</expiredays></certexpire>"


class TestPFSenseNotificationCertExpireModule(TestPFSenseModule):
    module = pfsense_notification_certexpire

    def write_config(self, certexpire=SAVED):
        with open(self.tmp_file, "w") as config:
            config.write("<pfsense><version>24.0</version><notifications><slack><enabled/></slack>{0}</notifications></pfsense>".format(certexpire))

    def run_module(self, changed=False, **params):
        with set_module_args(params):
            return self.changed(changed)

    def certexpire_config(self):
        certexpire = ET.parse(self.tmp_file).find("notifications/certexpire")
        if certexpire is None:
            return None
        return {child.tag: child.text or "" for child in certexpire}

    def test_create_with_defaults(self):
        """the omitted options get the values the webGUI writes"""
        result = self.run_module(changed=True, expiredays=30)
        self.assertEqual(self.certexpire_config(), dict(enable="enabled", ignore_revoked="disabled", expiredays="30"))
        self.assertEqual(result["commands"], ["create notification_certexpire certexpire, enable=True, expiredays='30', ignore_revoked=False"])
        self.phpshell.assert_not_called()

    def test_create_default_expiredays(self):
        """the threshold gets the 27 days the webGUI writes when it is empty"""
        result = self.run_module(changed=True, ignore_revoked=True)
        self.assertEqual(self.certexpire_config(), dict(enable="enabled", ignore_revoked="enabled", expiredays="27"))
        self.assertEqual(result["commands"], ["create notification_certexpire certexpire, enable=True, expiredays='27', ignore_revoked=True"])

    def test_create_all(self):
        result = self.run_module(changed=True, enable=False, expiredays=10, ignore_revoked=True)
        self.assertEqual(self.certexpire_config(), dict(enable="disabled", ignore_revoked="enabled", expiredays="10"))
        self.assertEqual(result["commands"], ["create notification_certexpire certexpire, enable=False, expiredays='10', ignore_revoked=True"])

    def test_unchanged(self):
        self.write_config()
        result = self.run_module(enable=True, expiredays=27, ignore_revoked=False)
        self.assertEqual(result["commands"], [])
        self.assertFalse(os.path.exists(self.backup_file))

    @parameterized.expand(
        [
            (dict(enable=False), dict(enable="disabled"), "enable=False"),
            (dict(ignore_revoked=True), dict(ignore_revoked="enabled"), "ignore_revoked=True"),
            (dict(expiredays=60), dict(expiredays="60"), "expiredays='60'"),
            (dict(expiredays=1, ignore_revoked=True), dict(expiredays="1", ignore_revoked="enabled"), "expiredays='1', ignore_revoked=True"),
        ]
    )
    def test_update(self, params, stored, command):
        """an update changes only the given options"""
        self.write_config()
        result = self.run_module(changed=True, **params)
        expected = dict(enable="enabled", ignore_revoked="disabled", expiredays="27")
        expected.update(stored)
        self.assertEqual(self.certexpire_config(), expected)
        self.assertEqual(result["commands"], ["update notification_certexpire certexpire set " + command])
        self.assertIsNotNone(ET.parse(self.tmp_file).find("notifications/slack/enabled"))
        self.phpshell.assert_not_called()

    def test_enable_from_disabled(self):
        self.write_config(SAVED.replace("<enable>enabled</enable>", "<enable>disabled</enable>"))
        result = self.run_module(changed=True, enable=True)
        self.assertEqual(self.certexpire_config()["enable"], "enabled")
        self.assertEqual(result["commands"], ["update notification_certexpire certexpire set enable=True"])

    def test_missing_values_are_written(self):
        """a value that is missing is written, even when pfSense reads the missing value the same way"""
        self.write_config("<certexpire></certexpire>")
        result = self.run_module(changed=True, enable=True, ignore_revoked=False)
        self.assertEqual(self.certexpire_config(), dict(enable="enabled", ignore_revoked="disabled"))
        self.assertEqual(result["commands"], ["update notification_certexpire certexpire set enable=True, ignore_revoked=False"])

    def test_check_mode(self):
        self.write_config()
        result = self.run_module(changed=True, expiredays=60, _ansible_check_mode=True, _ansible_diff=True)
        self.assertEqual(result["diff"]["before"]["expiredays"], "27")
        self.assertEqual(result["diff"]["after"]["expiredays"], "60")
        self.assertEqual(self.certexpire_config()["expiredays"], "27")
        self.assertFalse(os.path.exists(self.backup_file))

    def test_empty_task(self):
        self.run_module()
        self.assertIsNone(self.certexpire_config())
        self.assertFalse(os.path.exists(self.backup_file))

    @parameterized.expand([(0,), (-1,), (True,)])
    def test_invalid_expiredays(self, value):
        self.write_config()
        with set_module_args(dict(expiredays=value)):
            self.assertEqual(self.failed()["msg"], "expiredays must be a positive integer")
        self.assertFalse(os.path.exists(self.backup_file))
