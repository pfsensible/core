# Copyright: (c) 2018, Frederic Bor <frederic.bor@wanadoo.fr>
# Copyright: (c) 2024, Orioni Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from pathlib import Path
from xml.etree import ElementTree as ET

from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args
from ansible_collections.pfsensible.core.plugins.modules import pfsense_interface_group
from ansible_collections.pfsensible.core.plugins.module_utils.interface_group import PFSenseInterfaceGroupModule
from .pfsense_module import TestPFSenseModule


class TestPFSenseInterfaceGroupModule(TestPFSenseModule):
    module = pfsense_interface_group

    def __init__(self, *args, **kwargs):
        super(TestPFSenseInterfaceGroupModule, self).__init__(*args, **kwargs)
        self.config_file = "pfsense_interface_config.xml"
        self.pfmodule = PFSenseInterfaceGroupModule

    def setUp(self):
        """mocking up"""

        def php_mock(command):
            if "get_interface_list" in command:
                interfaces = dict()
                interfaces["vmx0"] = dict()
                interfaces["vmx1"] = dict(descr="notuniq")
                interfaces["vmx2"] = dict(descr="notuniq")
                interfaces["vmx3"] = dict()
                interfaces["vmx0.100"] = dict(descr="uniq")
                interfaces["vmx1.1100"] = dict()
                return interfaces
            return ["autoselect"]

        super(TestPFSenseInterfaceGroupModule, self).setUp()

        self.php.return_value = None
        self.php.side_effect = php_mock

    def tearDown(self):
        """mocking down"""
        super(TestPFSenseInterfaceGroupModule, self).tearDown()

        self.php.stop()

    ##############
    # tests utils
    #
    def get_target_elt(self, obj, absent=False, module_result=None):
        """get the generated interface group xml definition"""
        elt_filter = {}
        elt_filter["ifname"] = obj["name"]

        return self.assert_has_xml_tag("ifgroups", elt_filter, absent=absent)

    def check_target_elt(self, obj, target_elt):
        """test the xml definition of interface group"""

        # descr, members
        if obj.get("descr"):
            self.assert_xml_elt_equal(target_elt, "descr", obj["descr"])
        else:
            self.assert_xml_elt_is_none_or_empty(target_elt, "descr")

        if obj.get("members"):
            self.assert_xml_elt_equal(target_elt, "members", " ".join(obj["members"]))
        else:
            self.assert_not_find_xml_elt(target_elt, "members")

    ##############
    # tests
    #
    def test_interface_group_create(self):
        """test creation of a new interface group"""
        interface_group = dict(name="IFGROUP2", members=["wan", "lan"])
        command = "create interface_group 'IFGROUP2', members='wan lan'"
        self.do_module_test(interface_group, command=command)

    def test_interface_group_create_with_descr(self):
        """test creation of a new interface group with a description"""
        interface_group = dict(name="IFGROUP2", members=["wan", "lan"], descr="Primary interfaces")
        command = "create interface_group 'IFGROUP2', descr='Primary interfaces', members='wan lan'"
        self.do_module_test(interface_group, command=command)

    def test_interface_group_delete(self):
        """test deletion of an interface group"""
        interface_group = dict(name="IFGROUP1", state="absent")
        command = "delete interface_group 'IFGROUP1'"
        self.do_module_test(interface_group, delete=True, command=command)

    def test_interface_group_update_noop(self):
        """test not updating a interface group"""
        interface_group = dict(name="IFGROUP1", members=["opt1", "opt3"])
        self.do_module_test(interface_group, changed=False)

    def test_interface_group_update_descr(self):
        """test updating interface group description"""
        interface_group = dict(name="IFGROUP1", members=["opt1", "opt3"], descr="Opt Interfaces")
        command = "update interface_group 'IFGROUP1' set descr='Opt Interfaces'"
        self.do_module_test(interface_group, changed=True, command=command)

    def test_interface_group_update_members(self):
        """test updating interface group members"""
        interface_group = dict(name="IFGROUP1", members=["opt1", "opt2"])
        command = "update interface_group 'IFGROUP1' set members='opt1 opt2'"
        self.do_module_test(interface_group, changed=True, command=command)

    def test_interface_group_error_no_members(self):
        """test error no members specified"""
        interface_group = dict(name="IFGROUP2", descr="Primary interfaces")
        msg = "state is present but all of the following are missing: members"
        self.do_module_test(interface_group, failed=True, msg=msg)

    def test_interface_group_error_member_does_not_exist(self):
        """test error member does not exist"""
        interface_group = dict(name="IFGROUP2", members=["blah"], descr="Primary interfaces")
        msg = 'Unknown interface name "blah".'
        self.do_module_test(interface_group, failed=True, msg=msg)

    def test_interface_group_error_members_not_uniq(self):
        """test error member does not exist"""
        interface_group = dict(name="IFGROUP2", members=["opt1", "opt1"], descr="Primary interfaces")
        msg = "List of members is not unique."
        self.do_module_test(interface_group, failed=True, msg=msg)

    def test_interface_group_rejects_interface_identifiers_and_descriptions(self):
        self.load_fixtures()
        config = Path(self.tmp_file)
        tree = ET.parse(config)
        tree.find("interfaces/wan/descr").text = "Primary uplink"
        tree.find("interfaces/opt2/descr").text = "Backup"
        tree.write(config, encoding="utf-8")
        before = config.read_bytes()

        for name in ("WAN", "backup"):
            with self.subTest(name=name), set_module_args(dict(name=name, members=["lan"])):
                self.assertEqual(self.failed()["msg"], f'Interface group name "{name}" is already used by an interface.')

        self.assertEqual(config.read_bytes(), before)
        self.phpshell.assert_not_called()

    def test_interface_group_can_delete_a_legacy_conflicting_name(self):
        self.load_fixtures()
        tree = ET.parse(self.tmp_file)
        tree.find("ifgroups/ifgroupentry[ifname='IFGROUP1']/ifname").text = "WAN"
        tree.write(self.tmp_file, encoding="utf-8")

        with set_module_args(dict(name="WAN", state="absent")):
            self.changed(True)
            self.changed(False)
        self.assertIsNone(ET.parse(self.tmp_file).find("ifgroups/ifgroupentry[ifname='WAN']"))

    def assert_removed_members(self, members):
        """check the members the last php command takes out of IFGROUP1"""
        command = self.phpshell.call_args[0][0]
        if members is None:
            self.assertNotIn("-group", command)
        else:
            self.assertIn('explode(" ", "{0}")'.format(members), command)
            self.assertIn('" -group " . escapeshellarg("IFGROUP1")', command)

    def test_interface_group_update_removes_members(self):
        """test taking an interface out of the group on the system too"""
        self.load_fixtures()
        with set_module_args(dict(name="IFGROUP1", members=["opt1", "opt2"], _ansible_check_mode=True)):
            self.changed(True)
        self.phpshell.assert_not_called()

        with set_module_args(dict(name="IFGROUP1", members=["opt1", "opt2"])):
            self.changed(True)
            self.assert_removed_members("opt3")
            self.assertIn("interface_group_setup($ifgroupentry);", self.phpshell.call_args[0][0])
            self.changed(False)
        self.phpshell.assert_called_once()

    def test_interface_group_clear_members(self):
        """Keep the group but remove all of its members."""
        self.load_fixtures()
        with set_module_args(dict(name="IFGROUP1", members=[])):
            self.changed(True)
            self.assert_removed_members("opt1 opt3")
            self.assertNotIn("interface_group_setup", self.phpshell.call_args[0][0])
            group = ET.parse(self.tmp_file).find("ifgroups/ifgroupentry[ifname='IFGROUP1']")
            self.assertIsNotNone(group)
            self.assertFalse(group.findtext("members"))
            self.changed(False)
        self.phpshell.assert_called_once()

    def test_interface_group_update_only_adds_members(self):
        """test that nothing is taken out when no member is removed"""
        self.load_fixtures()
        with set_module_args(dict(name="IFGROUP1", members=["opt1", "opt3", "opt2"])):
            self.changed(True)
        self.assert_removed_members(None)

    def test_interface_group_delete_removes_members(self):
        """test taking all the interfaces out of a deleted group"""
        self.load_fixtures()
        with set_module_args(dict(name="IFGROUP1", state="absent")):
            self.changed(True)
            self.assert_removed_members("opt1 opt3")
            self.changed(False)
        self.phpshell.assert_called_once()
