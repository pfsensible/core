# Copyright: (c) 2026, Orion Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from pathlib import Path
import xml.etree.ElementTree as ET

from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args
from ansible_collections.pfsensible.core.plugins.modules import pfsense_nat_rule_separator
from .pfsense_module import TestPFSenseModule


class TestPFSenseNatRuleSeparatorModule(TestPFSenseModule):
    module = pfsense_nat_rule_separator

    def setUp(self):
        super().setUp()
        self.config_path = Path(self.tmp_file)
        self.config_path.write_text(
            """<pfsense>
                <version>24.0</version>
                <nat>
                    <outbound><rule><descr>Outbound</descr></rule></outbound>
                    <rule><descr>SSH</descr><interface>wan</interface></rule>
                    <onetoone><descr>One-to-one</descr></onetoone>
                    <rule><descr>HTTPS</descr><interface>lan</interface><disabled/></rule>
                </nat>
                <filter><separator><lan>
                    <sep0><text>Maintenance</text><row>fr0</row><color>bg-info</color><if>lan</if></sep0>
                </lan></separator></filter>
            </pfsense>""",
            encoding="utf-8",
        )

    def run_separator(self, changed=True, **params):
        with set_module_args(dict(name="Maintenance", **params)):
            return self.changed(changed)

    def separators(self):
        return ET.parse(self.tmp_file).findall("nat/separator/*")

    def test_create_move_and_preserve_position(self):
        original = ET.parse(self.tmp_file)
        result = self.run_separator(before="HTTPS")
        self.assertEqual(result["commands"], ["create nat_rule_separator 'Maintenance', color='info', before='HTTPS'"])
        self.assertEqual(result["diff"]["after"]["row"], "fr1")
        self.assertEqual([(sep.tag, sep.findtext("row")) for sep in self.separators()], [("sep0", "fr1")])
        self.run_separator(changed=False, before="HTTPS")

        self.run_separator(after="HTTPS", color="warning")
        self.run_separator(changed=False, color="warning")
        self.assertEqual(self.separators()[0].findtext("row"), "fr2")
        self.assertEqual(self.separators()[0].findtext("color"), "bg-warning")

        updated = ET.parse(self.tmp_file)
        for section in ("filter", "nat/outbound", "nat/onetoone"):
            self.assertEqual(ET.tostring(original.find(section)), ET.tostring(updated.find(section)))
        self.phpshell.assert_not_called()

    def test_default_top_and_bottom(self):
        self.run_separator()
        self.assertEqual(self.separators()[0].findtext("row"), "fr2")
        self.run_separator(after="top")
        self.assertEqual(self.separators()[0].findtext("row"), "fr0")
        self.run_separator(before="bottom")
        self.assertEqual(self.separators()[0].findtext("row"), "fr2")

    def test_create_when_nat_section_is_missing(self):
        self.config_path.write_text("<pfsense><version>24.0</version></pfsense>", encoding="utf-8")
        original = self.config_path.read_bytes()
        self.run_separator(changed=False, state="absent")
        result = self.run_separator(_ansible_check_mode=True)
        self.assertEqual(result["diff"]["after"]["row"], "fr0")
        self.assertEqual(self.config_path.read_bytes(), original)
        self.run_separator()
        self.run_separator(changed=False)
        self.assertEqual(self.separators()[0].findtext("row"), "fr0")

    def test_check_mode_and_delete_existing_webgui_separator(self):
        tree = ET.parse(self.tmp_file)
        separator = ET.SubElement(tree.find("nat"), "separator")
        separator.extend(
            [
                ET.fromstring("<sep0><row>fr1</row><text>Maintenance</text><color>bg-info</color><if/></sep0>"),
                ET.fromstring("<sep1><row>fr2</row><text>Other</text><color>bg-info</color><if/></sep1>"),
            ]
        )
        tree.write(self.tmp_file)
        original = self.config_path.read_bytes()
        self.run_separator(state="absent", _ansible_check_mode=True)
        self.assertEqual(self.config_path.read_bytes(), original)
        self.run_separator(state="absent")
        self.assertEqual([(sep.tag, sep.findtext("text")) for sep in self.separators()], [("sep0", "Other")])
        self.run_separator(changed=False, state="absent")

    def test_missing_anchor(self):
        original = self.config_path.read_bytes()
        with set_module_args(dict(name="Maintenance", before="Outbound")):
            result = self.failed()
        self.assertEqual(result["msg"], "Failed to find NAT port forward rule=Outbound")
        self.assertEqual(self.config_path.read_bytes(), original)

    def test_categorized_rules_use_native_display_order(self):
        tree = ET.parse(self.tmp_file)
        ET.SubElement(tree.find("nat/rule"), "force_category").text = "pfc_allnat/*/*"
        tree.write(self.tmp_file)
        self.php.return_value = ["HTTPS", "SSH"]
        self.run_separator(before="SSH")
        self.assertEqual(self.separators()[0].findtext("row"), "fr1")
