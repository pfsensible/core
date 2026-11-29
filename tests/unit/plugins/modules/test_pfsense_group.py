# Copyright: (c) 2026, Orion Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from pathlib import Path
import xml.etree.ElementTree as ET

from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args
from ansible_collections.pfsensible.core.plugins.modules import pfsense_group
from .pfsense_module import TestPFSenseModule


class TestPFSenseGroupModule(TestPFSenseModule):
    module = pfsense_group

    def test_group_create_update_and_delete(self):
        config = Path(self.tmp_file)
        config.write_text(
            "<pfsense><version>24.0</version><system><nextgid>2000</nextgid><group><name>admins</name><gid>1999</gid></group></system></pfsense>",
            encoding="utf-8",
        )
        group_path = "system/group[name='operators']"
        present = {"name": "operators", "state": "present"}
        with set_module_args(dict(present, descr="Operator group")):
            self.changed(True)
            self.changed(False)
        group = ET.parse(config).find(group_path)
        self.assertEqual(group.findtext("description"), "Operator group")
        self.assertIsNone(group.find("descr"))
        self.assertEqual(group.findtext("gid"), "2000")

        with set_module_args(present):
            self.changed(True)
            self.changed(False)
        self.assertEqual(ET.parse(config).findtext(group_path + "/description"), "")

        with set_module_args(dict(present, state="absent")):
            self.changed(True)
            self.changed(False)
        self.assertIsNone(ET.parse(config).find(group_path))

    ##############
    # nextgid
    #
    def write_config(self, groups="", nextgid="<nextgid>2000</nextgid>"):
        """write a config where nextgid is 2000 (or the element given), with the admins group and the groups given"""
        Path(self.tmp_file).write_text(
            "<pfsense><version>24.0</version><system>" + nextgid + "<group><name>admins</name><gid>1999</gid></group>" + groups + "</system></pfsense>",
            encoding="utf-8",
        )

    def assert_gid_and_nextgid(self, gid, nextgid):
        """check the gid of the operators group and system/nextgid in the config"""
        config = ET.parse(self.tmp_file)
        self.assertEqual(config.findtext("system/group[name='operators']/gid"), gid)
        self.assertEqual(config.findtext("system/nextgid"), nextgid)

    def test_group_create_gid_above_nextgid(self):
        """test that creating a group with a gid above nextgid moves nextgid past it"""
        self.write_config()
        with set_module_args(dict(name="operators", state="present", gid="2005")):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["create group operators"])
        self.assert_gid_and_nextgid("2005", "2006")

    def test_group_create_gid_equal_to_nextgid(self):
        """test that creating a group with a gid equal to nextgid moves nextgid past it"""
        self.write_config()
        with set_module_args(dict(name="operators", state="present", gid="2000")):
            self.changed(True)
        self.assert_gid_and_nextgid("2000", "2001")

    def test_group_create_gid_below_nextgid(self):
        """test that creating a group with a gid below nextgid leaves nextgid unchanged, compared as numbers ("900" > "2000" as text)"""
        self.write_config()
        with set_module_args(dict(name="operators", state="present", gid="900")):
            self.changed(True)
        self.assert_gid_and_nextgid("900", "2000")

    def test_group_create_gid_with_more_digits_than_nextgid(self):
        """test that a gid with more digits than nextgid moves it, compared as numbers ("10000" < "2000" as text)"""
        self.write_config()
        with set_module_args(dict(name="operators", state="present", gid="10000")):
            self.changed(True)
        self.assert_gid_and_nextgid("10000", "10001")

    def test_group_create_gid_not_a_number(self):
        """test that a gid that is not a number leaves nextgid unchanged"""
        self.write_config()
        with set_module_args(dict(name="operators", state="present", gid="abc")):
            self.changed(True)
        self.assert_gid_and_nextgid("abc", "2000")

    def test_group_create_gid_with_nextgid_not_a_number(self):
        """test that a nextgid that is not a number is left unchanged"""
        self.write_config(nextgid="<nextgid>x</nextgid>")
        with set_module_args(dict(name="operators", state="present", gid="2005")):
            self.changed(True)
        self.assert_gid_and_nextgid("2005", "x")

    def test_group_update_without_gid_change_leaves_nextgid(self):
        """test that an update that keeps the gid leaves nextgid unchanged, even when the gid is above it"""
        self.write_config("<group><name>operators</name><description></description><scope>local</scope><gid>2500</gid></group>")
        with set_module_args(dict(name="operators", state="present", gid="2500", descr="Operators")):
            self.changed(True)
        self.assert_gid_and_nextgid("2500", "2000")

    def test_group_create_gid_without_nextgid(self):
        """test that a config without nextgid gets none when a group is created with a gid"""
        self.write_config(nextgid="")
        with set_module_args(dict(name="operators", state="present", gid="2005")):
            self.changed(True)
        self.assert_gid_and_nextgid("2005", None)

    def test_group_create_without_gid_takes_nextgid(self):
        """test that creating a group without gid still takes nextgid and increments it"""
        self.write_config()
        with set_module_args(dict(name="operators", state="present")):
            self.changed(True)
        self.assert_gid_and_nextgid("2000", "2001")

    def test_group_update_gid_above_nextgid(self):
        """test that changing the gid of a group to a value above nextgid moves nextgid past it"""
        self.write_config("<group><name>operators</name><description></description><scope>local</scope><gid>1990</gid></group>")
        with set_module_args(dict(name="operators", state="present", gid="2010")):
            result = self.changed(True)
        self.assertEqual(result["diff"]["before"]["gid"], "1990")
        self.assertEqual(result["diff"]["after"]["gid"], "2010")
        self.assert_gid_and_nextgid("2010", "2011")

    def test_group_create_gid_above_nextgid_check_mode(self):
        """test that check mode reports the creation and writes neither the group nor nextgid"""
        self.write_config()
        with set_module_args(dict(name="operators", state="present", gid="2005", _ansible_check_mode=True)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["create group operators"])
        self.assertEqual(result["diff"]["after"]["gid"], "2005")
        self.assertFalse(Path(self.backup_file).exists())
        self.assert_gid_and_nextgid(None, "2000")
