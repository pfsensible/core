# Copyright: (c) 2018, Frederic Bor <frederic.bor@wanadoo.fr>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from base64 import b64decode
import json
import re
import xml.etree.ElementTree as ET

from ansible_collections.pfsensible.core.plugins.modules import pfsense_vlan
from ansible_collections.pfsensible.core.plugins.module_utils.vlan import PFSenseVlanModule
from .pfsense_module import TestPFSenseModule


class TestPFSenseVlanModule(TestPFSenseModule):
    module = pfsense_vlan

    def __init__(self, *args, **kwargs):
        super(TestPFSenseVlanModule, self).__init__(*args, **kwargs)
        self.config_file = "pfsense_vlan_config.xml"
        self.pfmodule = PFSenseVlanModule
        self.edit_config = None

    def load_fixtures(self):
        super(TestPFSenseVlanModule, self).load_fixtures()
        if self.edit_config is not None:
            tree = ET.parse(self.tmp_file)
            self.edit_config(tree.getroot())
            tree.write(self.tmp_file, encoding="utf-8", short_empty_elements=False)

    ##############
    # tests utils
    #

    def get_target_elt(self, obj, absent=False, module_result=None):
        """get the generated vlan xml definition"""
        elt_filter = {}
        elt_filter["if"] = self.unalias_interface(obj["interface"], physical=True)
        elt_filter["tag"] = str(obj["vlan_id"])

        return self.assert_has_xml_tag("vlans", elt_filter, absent=absent)

    def check_target_elt(self, obj, target_elt):
        """test the xml definition of vlan"""

        # checking vlanif
        self.assert_xml_elt_equal(target_elt, "vlanif", "{0}.{1}".format(self.unalias_interface(obj["interface"], physical=True), obj["vlan_id"]))

        # checking descr
        if "descr" in obj:
            self.assert_xml_elt_equal(target_elt, "descr", obj["descr"])
        else:
            self.assert_xml_elt_is_none_or_empty(target_elt, "descr")

        # checking priority
        if "priority" in obj and obj["priority"] is not None:
            self.assert_xml_elt_equal(target_elt, "pcp", str(obj["priority"]))
        else:
            self.assert_xml_elt_is_none_or_empty(target_elt, "pcp")

    def assert_applied(self, changes):
        """check the changes passed to the apply code"""
        self.phpshell.assert_called_once()
        php = self.phpshell.call_args[0][0]
        self.assertEqual(json.loads(b64decode(re.search(r'base64_decode\("([^"]+)"\)', php).group(1))), changes)

    ##############
    # tests
    #
    def test_vlan_create(self):
        """test creation of a new vlan"""
        vlan = dict(vlan_id=100, interface="vmx0")
        command = "create vlan 'vmx0.100', descr='', priority=''"
        self.do_module_test(vlan, command=command)
        self.assert_applied([{"configure": {"tag_type": "ctag", "if": "vmx0", "tag": "100", "pcp": "", "descr": "", "vlanif": "vmx0.100"}}])

    def test_vlan_create_with_assigned_name(self):
        """test creation of a new vlan using assigned name"""
        vlan = dict(vlan_id=100, interface="vpn")
        command = "create vlan 'vmx2.100', descr='', priority=''"
        self.do_module_test(vlan, command=command)

    def test_vlan_create_with_friendly_name(self):
        """test creation of a new vlan using friendly name"""
        vlan = dict(vlan_id=100, interface="opt2")
        command = "create vlan 'vmx3.100', descr='', priority=''"
        self.do_module_test(vlan, command=command)

    def test_vlan_create_with_wrong_inteface(self):
        """test creation of a new vlan using wrong interface"""
        vlan = dict(vlan_id=100, interface="opt3")
        msg = "Vlans can't be set on interface opt3"
        self.do_module_test(vlan, failed=True, msg=msg)

    def test_vlan_create_with_wrong_vlan(self):
        """test creation of a new vlan using wrong vlan_id"""
        vlan = dict(vlan_id=0, interface="opt2")
        msg = "vlan_id must be between 1 and 4094 on interface opt2"
        self.do_module_test(vlan, failed=True, msg=msg)

    def test_vlan_create_with_wrong_prioriy(self):
        """test creation of a new vlan using wrong priority"""
        vlan = dict(vlan_id=100, interface="opt2", priority=8)
        msg = "priority must be between 0 and 7 on interface opt2"
        self.do_module_test(vlan, failed=True, msg=msg)

    def test_vlan_create_with_priority(self):
        """test creation of a new vlan"""
        vlan = dict(vlan_id=100, interface="vmx0", descr="voice")
        command = "create vlan 'vmx0.100', descr='voice', priority=''"
        self.do_module_test(vlan, command=command)

    def test_vlan_create_with_descr(self):
        """test creation of a new vlan"""
        vlan = dict(vlan_id=100, interface="vmx0", priority=5)
        command = "create vlan 'vmx0.100', descr='', priority='5'"
        self.do_module_test(vlan, command=command)

    def test_vlan_delete(self):
        """test deletion of a vlan"""
        vlan = dict(vlan_id=100, interface="vmx1")
        command = "delete vlan 'vmx1.100'"
        self.do_module_test(vlan, delete=True, command=command)

    def test_vlan_delete_used(self):
        """test deletion of a still used vlan"""
        vlan = dict(vlan_id=1100, interface="vmx1")
        self.do_module_test(vlan, delete=True, failed=True, msg="vlan 1100 on vmx1 cannot be deleted because it is still being used as an interface")

    def test_vlan_delete_unexistent(self):
        """test deletion of a vlan"""
        vlan = dict(vlan_id=1200, interface="vmx1")
        self.do_module_test(vlan, delete=True, changed=False)

    def test_vlan_update_noop(self):
        """test not updating a vlan"""
        vlan = dict(vlan_id=1100, interface="vmx1")
        self.do_module_test(vlan, changed=False)

    def test_vlan_update_priority(self):
        """test updating priority, which recreates the VLAN"""
        vlan = dict(vlan_id=1100, interface="vmx1", priority=1)
        command = "update vlan 'vmx1.1100' set priority='1'"
        self.do_module_test(vlan, changed=True, command=command)
        self.assert_applied([{"configure": {"if": "vmx1", "tag": "1100", "pcp": "1", "descr": "", "vlanif": "vmx1.1100", "tag_type": "ctag"}}])

    def test_vlan_update_priority_zero(self):
        """test that a priority of 0 instead of an empty one is saved without recreating the VLAN, pfSense applies both as 0"""
        vlan = dict(vlan_id=1100, interface="vmx1", priority=0)
        command = "update vlan 'vmx1.1100' set priority='0'"
        self.do_module_test(vlan, changed=True, command=command)
        self.phpshell.assert_not_called()

    def test_vlan_update_priority_zero_omitted(self):
        """test that an omitted priority instead of 0 is saved without recreating the VLAN, pfSense applies both as 0"""

        def edit(root):
            root.find("vlans/vlan[vlanif='vmx1.1100']/pcp").text = "0"

        self.edit_config = edit
        vlan = dict(vlan_id=1100, interface="vmx1")
        command = "update vlan 'vmx1.1100' set priority=''"
        self.do_module_test(vlan, changed=True, command=command)
        self.phpshell.assert_not_called()

    def test_vlan_update_descr(self):
        """test updating descr, which is saved without recreating the VLAN"""
        vlan = dict(vlan_id=1100, interface="vmx1", descr="test")
        command = "update vlan 'vmx1.1100' set descr='test'"
        self.do_module_test(vlan, changed=True, command=command)
        self.phpshell.assert_not_called()

    def test_vlan_update_descr_and_priority(self):
        """test that a description change with another change recreates the VLAN"""
        vlan = dict(vlan_id=1100, interface="vmx1", descr="test", priority=1)
        command = "update vlan 'vmx1.1100' set priority='1', descr='test'"
        self.do_module_test(vlan, changed=True, command=command)
        self.assert_applied([{"configure": {"if": "vmx1", "tag": "1100", "pcp": "1", "descr": "test", "vlanif": "vmx1.1100", "tag_type": "ctag"}}])
