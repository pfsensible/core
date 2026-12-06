# Copyright: (c) 2026, Orion Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from pathlib import Path
import xml.etree.ElementTree as ET

from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args
from ansible_collections.pfsensible.core.plugins.modules import pfsense_cron
from .pfsense_module import TestPFSenseModule


JOB = dict(minute="0", hour="3", mday="*", month="*", wday="*", who="root", command="/bin/echo 'a & b'")
OTHER_SCHEDULE = dict(JOB, minute="00")
OTHER_USER = dict(JOB, who="operator")
SYSTEM_JOB = dict(JOB, command="/usr/sbin/newsyslog")


class TestPFSenseCronModule(TestPFSenseModule):
    module = pfsense_cron

    def setUp(self):
        super().setUp()
        self.config = Path(self.tmp_file)

    def write_entries(self, *entries):
        tree = ET.parse(self.config)
        cron = ET.SubElement(tree.getroot(), "cron")
        for entry in entries:
            item = ET.SubElement(cron, "item")
            for field, value in entry.items():
                ET.SubElement(item, field).text = value
        tree.write(self.config, encoding="utf-8")

    def entries(self):
        return [{child.tag: child.text for child in item} for item in ET.parse(self.config).findall("cron/item")]

    def run_module(self, changed=False, **params):
        self.phpshell.reset_mock()
        with set_module_args(params):
            return self.changed(changed)

    def assert_rejected(self, msg, **params):
        before = self.config.read_bytes()
        self.phpshell.reset_mock()
        with set_module_args(params):
            self.assertIn(msg, self.failed()["msg"])
        self.assertEqual(self.config.read_bytes(), before)
        self.phpshell.assert_not_called()

    def test_exact_add_and_remove(self):
        self.write_entries(SYSTEM_JOB, OTHER_SCHEDULE, OTHER_USER)

        def check_saved_config(command, debug):
            self.assertEqual(self.entries(), [SYSTEM_JOB, OTHER_SCHEDULE, OTHER_USER, JOB])
            self.assertIn("configure_cron();", command)
            self.assertFalse(debug)
            return 0, "", ""

        self.phpshell.side_effect = check_saved_config
        result = self.run_module(changed=True, **JOB)
        self.assertEqual(result["diff"], dict(before=dict(cron=[]), after=dict(cron=[JOB])))
        self.assertEqual(len(result["commands"]), 1)
        self.assertEqual(result["commands"][0].count("minute="), 1)
        self.phpshell.assert_called_once()
        self.phpshell.side_effect = None

        self.run_module(**JOB)
        self.phpshell.assert_not_called()
        result = self.run_module(changed=True, state="absent", **JOB)
        self.assertEqual(result["diff"], dict(before=dict(cron=[JOB]), after=dict(cron=[])))
        self.assertEqual(self.entries(), [SYSTEM_JOB, OTHER_SCHEDULE, OTHER_USER])
        self.phpshell.assert_called_once()
        self.run_module(state="absent", **JOB)
        self.phpshell.assert_not_called()

    def test_composite_key_update(self):
        original = dict(JOB, extra="preserved")
        updated = dict(original, hour="4")
        self.write_entries(OTHER_USER, original, SYSTEM_JOB)
        params = dict(keys=["who", "command"], who=JOB["who"], command=JOB["command"], hour=4)

        before = self.config.read_bytes()
        result = self.run_module(changed=True, _ansible_check_mode=True, **params)
        self.assertEqual(result["diff"], dict(before=dict(cron=[original]), after=dict(cron=[updated])))
        self.assertEqual(self.config.read_bytes(), before)
        self.phpshell.assert_not_called()

        self.run_module(changed=True, **params)
        self.assertEqual(self.entries(), [OTHER_USER, updated, SYSTEM_JOB])
        self.phpshell.assert_called_once()
        self.run_module(**params)
        self.phpshell.assert_not_called()

    def test_ambiguous_key_and_remove_all_matches(self):
        self.write_entries(JOB, OTHER_USER, OTHER_SCHEDULE, SYSTEM_JOB)
        params = dict(keys=["who", "command"], who=JOB["who"], command=JOB["command"])
        self.assert_rejected("Found 2 cron entries", **params)

        before = self.config.read_bytes()
        expected_diff = dict(before=dict(cron=[JOB, OTHER_SCHEDULE]), after=dict(cron=[]))
        result = self.run_module(changed=True, state="absent", minute="0", _ansible_check_mode=True, **params)
        self.assertEqual(result["diff"], expected_diff)
        self.assertEqual(self.config.read_bytes(), before)
        self.phpshell.assert_not_called()

        result = self.run_module(changed=True, state="absent", minute="0", **params)
        self.assertEqual(result["diff"], expected_diff)
        self.assertEqual(len(result["commands"]), 2)
        self.assertEqual(self.entries(), [OTHER_USER, SYSTEM_JOB])
        self.phpshell.assert_called_once()

    def test_duplicate_exact_matches(self):
        self.write_entries(JOB, JOB, OTHER_SCHEDULE)
        self.assert_rejected("Found 2 cron entries", **JOB)
        self.run_module(changed=True, state="absent", **JOB)
        self.assertEqual(self.entries(), [OTHER_SCHEDULE])

    def test_missing_cron_section(self):
        self.run_module(state="absent", **JOB)
        self.assertIsNone(ET.parse(self.config).find("cron"))
        self.run_module(changed=True, keys=["command"], **JOB)
        self.assertEqual(self.entries(), [JOB])
        self.run_module(keys=["command"], **JOB)
        self.phpshell.assert_not_called()

    def test_invalid_arguments(self):
        self.assert_rejected("nonempty list of distinct cron fields", keys=[], **JOB)
        self.assert_rejected("nonempty list of distinct cron fields", keys=["command", "command"], **JOB)
        self.assert_rejected("state", keys=["state"], **JOB)
        self.assert_rejected("required for matching: who", keys=["who", "command"], command=JOB["command"])
        self.assert_rejected("required for matching", state="absent", command=JOB["command"])
        self.assert_rejected("required for creation", keys=["command"], command=JOB["command"])
        multiline = JOB.copy()
        multiline["command"] = "/bin/echo a\n/bin/echo b"
        self.assert_rejected("single-line value", **multiline)

    def test_reload_failure_reports_saved_change(self):
        self.phpshell.return_value = (1, "", "reload failed")
        with set_module_args(JOB.copy()):
            result = self.failed()
        self.assertTrue(result["changed"])
        self.assertEqual(result["stderr"], "reload failed")
        self.assertEqual(self.entries(), [JOB])
