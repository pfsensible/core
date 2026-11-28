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
