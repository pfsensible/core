# Copyright: (c) 2026, Romain Tiennot
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from base64 import b64decode
import json
import os
import re
import xml.etree.ElementTree as ET

from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args
from ansible_collections.pfsensible.core.plugins.modules import pfsense_lagg
from ansible_collections.pfsensible.core.plugins.module_utils.lagg import PFSenseLaggModule
from .pfsense_module import TestPFSenseModule

# Physical interfaces, as get_interface_list() returns them, then every interface of the system.
PORTS = ["igb0", "igb1", "igb2", "igb3", "igb4", "igb5", "igb6", "igb7", "ix0", "ix1", "ix2", "ix3", "ix4", "ix5", "em0", "em1", "em2", "em3"]
SYSTEM_INTERFACES = PORTS + ["lagg0", "lagg1", "lagg2", "lagg4", "lagg5", "lagg6", "lagg0.110", "lagg4.20", "igb4.30", "lo0", "enc0", "pflog0", "pfsync0"]


class TestPFSenseLaggModule(TestPFSenseModule):
    module = pfsense_lagg

    def __init__(self, *args, **kwargs):
        super(TestPFSenseLaggModule, self).__init__(*args, **kwargs)
        self.config_file = "pfsense_lagg_config.xml"
        self.pfmodule = PFSenseLaggModule
        self.edit_config = None

    def setUp(self):
        super(TestPFSenseLaggModule, self).setUp()
        self.php.return_value = dict(ports=list(PORTS), interfaces=list(SYSTEM_INTERFACES))

    def load_fixtures(self):
        super(TestPFSenseLaggModule, self).load_fixtures()
        if self.edit_config is not None:
            tree = ET.parse(self.tmp_file)
            self.edit_config(tree.getroot())
            tree.write(self.tmp_file, encoding="utf-8", short_empty_elements=False)

    ##############
    # tests utils
    #
    def get_target_elt(self, obj, absent=False, module_result=None):
        """get the LAGG from the resulting configuration"""
        laggif = obj.get("laggif")
        if laggif is None:
            diff = module_result["diff"]
            laggif = (diff["after"] or diff["before"])["laggif"]
        return self.assert_has_xml_tag("laggs", dict(laggif=laggif), absent=absent)

    def check_target_elt(self, obj, target_elt, fields=None):
        """check the stored fields, in their order"""
        self.assertEqual([(child.tag, child.text or "") for child in target_elt], fields)

    def assert_applied(self, change, *calls):
        """check the change passed to the apply code, and the PHP calls it makes"""
        self.phpshell.assert_called_once()
        php = self.phpshell.call_args[0][0]
        self.assertEqual(json.loads(b64decode(re.search(r'base64_decode\("([^"]+)"\)', php).group(1))), change)
        for call in calls:
            self.assertIn(call, php)

    def run_module(self, args, **kwargs):
        with set_module_args(args):
            return self.execute_module(**kwargs)

    ##############
    # create
    #
    def test_lagg_create(self):
        """test creating a LAGG with its name, members in the order of the system"""
        obj = dict(laggif="lagg3", descr="NEW", members=["ix5", "ix4"], proto="failover", failovermaster="ix5")
        fields = [("members", "ix4,ix5"), ("descr", "NEW"), ("laggif", "lagg3"), ("proto", "failover"), ("failovermaster", "ix5")]
        command = "create lagg 'lagg3', members='ix4,ix5', descr='NEW', proto='failover', failovermaster='ix5'"
        self.do_module_test(obj, command=command, fields=fields)
        self.assert_applied({"configure": dict(fields)}, "interface_lagg_configure($lagg)")

    def test_lagg_create_next_free(self):
        """test creating a LAGG without name: it takes the first free laggN"""
        obj = dict(descr="NEW", members=["ix4"], proto="none")
        fields = [("members", "ix4"), ("descr", "NEW"), ("laggif", "lagg3"), ("proto", "none")]
        self.do_module_test(obj, command="create lagg 'lagg3', members='ix4', descr='NEW', proto='none'", fields=fields)

    def test_lagg_create_next_free_on_system(self):
        """test creating a LAGG without name when the system already has the first free laggN of the configuration"""
        self.php.return_value["interfaces"].append("lagg3")
        obj = dict(descr="NEW", members=["ix4"], proto="none")
        fields = [("members", "ix4"), ("descr", "NEW"), ("laggif", "lagg7"), ("proto", "none")]
        self.do_module_test(obj, command="create lagg 'lagg7', members='ix4', descr='NEW', proto='none'", fields=fields)

    def test_lagg_create_next_free_in_config(self):
        """test creating a LAGG without name when a LAGG of the configuration is missing from the system"""
        self.php.return_value["interfaces"].remove("lagg2")
        obj = dict(descr="NEW", members=["ix4"], proto="none")
        fields = [("members", "ix4"), ("descr", "NEW"), ("laggif", "lagg3"), ("proto", "none")]
        self.do_module_test(obj, command="create lagg 'lagg3', members='ix4', descr='NEW', proto='none'", fields=fields)

    def test_lagg_create_first(self):
        """test creating the first LAGG, without laggs section"""

        def remove_laggs(root):
            root.remove(root.find("laggs"))
            root.remove(root.find("vlans"))
            root.remove(root.find("qinqs"))
            root.remove(root.find("ppps"))
            root.find("interfaces/lan/if").text = "igb7"
            root.find("interfaces").remove(root.find("interfaces/opt1"))
            root.find("interfaces").remove(root.find("interfaces/opt2"))

        self.edit_config = remove_laggs
        self.php.return_value["interfaces"] = list(PORTS)
        obj = dict(descr="FIRST", members=["ix0", "ix1"], proto="roundrobin")
        fields = [("members", "ix0,ix1"), ("descr", "FIRST"), ("laggif", "lagg0"), ("proto", "roundrobin")]
        self.do_module_test(obj, command="create lagg 'lagg0', members='ix0,ix1', descr='FIRST', proto='roundrobin'", fields=fields)

    def test_lagg_create_failover_default(self):
        """test the default failover master"""
        obj = dict(laggif="lagg3", members=["ix4", "ix5"], proto="failover")
        fields = [("members", "ix4,ix5"), ("descr", ""), ("laggif", "lagg3"), ("proto", "failover"), ("failovermaster", "auto")]
        self.do_module_test(obj, command="create lagg 'lagg3', members='ix4,ix5', descr='', proto='failover', failovermaster='auto'", fields=fields)

    def test_lagg_create_lacp_defaults(self):
        """test the default LACP timeout and hash"""
        obj = dict(laggif="lagg3", members=["ix4", "ix5"], proto="lacp")
        fields = [("members", "ix4,ix5"), ("descr", ""), ("laggif", "lagg3"), ("proto", "lacp"), ("lacptimeout", "slow"), ("lagghash", "l2,l3,l4")]
        command = "create lagg 'lagg3', members='ix4,ix5', descr='', proto='lacp', lacptimeout='slow', lagghash='l2,l3,l4'"
        self.do_module_test(obj, command=command, fields=fields)

    def test_lagg_create_lacp(self):
        """test creating a LACP LAGG with its options"""
        obj = dict(laggif="lagg3", members=["ix4", "ix5"], proto="lacp", lacptimeout="fast", lagghash="l3,l4")
        fields = [("members", "ix4,ix5"), ("descr", ""), ("laggif", "lagg3"), ("proto", "lacp"), ("lacptimeout", "fast"), ("lagghash", "l3,l4")]
        command = "create lagg 'lagg3', members='ix4,ix5', descr='', proto='lacp', lacptimeout='fast', lagghash='l3,l4'"
        self.do_module_test(obj, command=command, fields=fields)

    def test_lagg_create_loadbalance(self):
        """test that a loadbalance LAGG has a hash but no LACP timeout"""
        obj = dict(laggif="lagg3", members=["ix4", "ix5"], proto="loadbalance", lagghash="l2")
        fields = [("members", "ix4,ix5"), ("descr", ""), ("laggif", "lagg3"), ("proto", "loadbalance"), ("lagghash", "l2")]
        self.do_module_test(obj, command="create lagg 'lagg3', members='ix4,ix5', descr='', proto='loadbalance', lagghash='l2'", fields=fields)

    def test_lagg_create_check_mode(self):
        """test that check mode reports the creation without writing or applying it"""
        result = self.run_module(dict(descr="NEW", members=["ix4"], proto="none", _ansible_check_mode=True), changed=True)
        self.assertEqual(result["commands"], ["create lagg 'lagg3', members='ix4', descr='NEW', proto='none'"])
        self.assertEqual(result["diff"], dict(before={}, after=dict(members="ix4", descr="NEW", laggif="lagg3", proto="none")))
        self.assertFalse(os.path.exists(self.backup_file))
        self.phpshell.assert_not_called()

    ##############
    # update
    #
    def test_lagg_noop(self):
        """test a LAGG already as wanted, members listed in another order"""
        obj = dict(laggif="lagg0", descr="LAGG_LAN", members=["ix1", "ix0"], proto="failover", failovermaster="ix1")
        self.do_module_test(obj, changed=False)
        self.phpshell.assert_not_called()

    def test_lagg_noop_by_descr(self):
        """test a LAGG found by its description, already as wanted"""
        obj = dict(descr="LAGG_UPLINK", members=["igb1", "igb2"], proto="lacp", lacptimeout="fast", lagghash="l2,l3")
        self.do_module_test(obj, changed=False)

    def test_lagg_update_descr(self):
        """test updating the description, which is saved without recreating the LAGG"""
        obj = dict(laggif="lagg0", descr="LAN", members=["ix0", "ix1"], proto="failover", failovermaster="ix1")
        fields = [("members", "ix0,ix1"), ("descr", "LAN"), ("laggif", "lagg0"), ("proto", "failover"), ("failovermaster", "ix1")]
        self.do_module_test(obj, command="update lagg 'lagg0' set descr='LAN'", fields=fields)
        self.phpshell.assert_not_called()

    def test_lagg_update_descr_omitted(self):
        """test that an omitted description is empty"""
        obj = dict(laggif="lagg2", members=["em0", "em1"], proto="roundrobin")
        fields = [("members", "em0,em1"), ("descr", ""), ("laggif", "lagg2"), ("proto", "roundrobin")]
        self.do_module_test(obj, command="update lagg 'lagg2' set descr=''", fields=fields)
        self.phpshell.assert_not_called()

    def test_lagg_update_descr_and_proto(self):
        """test that a description change with another change recreates the LAGG"""
        obj = dict(laggif="lagg2", descr="SPARE", members=["em0", "em1"], proto="none")
        fields = [("members", "em0,em1"), ("descr", "SPARE"), ("laggif", "lagg2"), ("proto", "none")]
        self.do_module_test(obj, command="update lagg 'lagg2' set descr='SPARE', proto='none'", fields=fields)
        self.assert_applied({"configure": dict(fields)})

    def test_lagg_update_members(self):
        """test updating the members"""
        obj = dict(laggif="lagg2", descr="LAGG_UNUSED", members=["em3", "em0", "ix4"], proto="roundrobin")
        fields = [("members", "ix4,em0,em3"), ("descr", "LAGG_UNUSED"), ("laggif", "lagg2"), ("proto", "roundrobin")]
        self.do_module_test(obj, command="update lagg 'lagg2' set members='ix4,em0,em3'", fields=fields)
        self.assert_applied({"configure": dict(fields)})

    def test_lagg_update_by_descr(self):
        """test updating a LAGG found by its description"""
        obj = dict(descr="LAGG_UNUSED", members=["em0", "em1"], proto="loadbalance")
        fields = [("members", "em0,em1"), ("descr", "LAGG_UNUSED"), ("laggif", "lagg2"), ("proto", "loadbalance"), ("lagghash", "l2,l3,l4")]
        self.do_module_test(obj, command="update lagg 'lagg2' set proto='loadbalance', lagghash='l2,l3,l4'", fields=fields)

    def test_lagg_update_failovermaster(self):
        """test updating the failover master"""
        obj = dict(laggif="lagg0", descr="LAGG_LAN", members=["ix0", "ix1"], proto="failover", failovermaster="ix0")
        fields = [("members", "ix0,ix1"), ("descr", "LAGG_LAN"), ("laggif", "lagg0"), ("proto", "failover"), ("failovermaster", "ix0")]
        self.do_module_test(obj, command="update lagg 'lagg0' set failovermaster='ix0'", fields=fields)

    def test_lagg_update_failovermaster_omitted(self):
        """test that an omitted failover master is auto"""
        obj = dict(laggif="lagg0", descr="LAGG_LAN", members=["ix0", "ix1"], proto="failover")
        fields = [("members", "ix0,ix1"), ("descr", "LAGG_LAN"), ("laggif", "lagg0"), ("proto", "failover"), ("failovermaster", "auto")]
        self.do_module_test(obj, command="update lagg 'lagg0' set failovermaster='auto'", fields=fields)

    def test_lagg_update_failover_to_lacp(self):
        """test that a new protocol drops the failover master and adds the LACP options"""
        obj = dict(laggif="lagg0", descr="LAGG_LAN", members=["ix0", "ix1"], proto="lacp")
        fields = [("members", "ix0,ix1"), ("descr", "LAGG_LAN"), ("laggif", "lagg0"), ("proto", "lacp"), ("lacptimeout", "slow"), ("lagghash", "l2,l3,l4")]
        command = "update lagg 'lagg0' set proto='lacp', failovermaster=none, lacptimeout='slow', lagghash='l2,l3,l4'"
        self.do_module_test(obj, command=command, fields=fields)

    def test_lagg_update_lacp_to_roundrobin(self):
        """test that a new protocol drops the LACP options"""
        obj = dict(laggif="lagg1", descr="LAGG_UPLINK", members=["igb1", "igb2"], proto="roundrobin")
        fields = [("members", "igb1,igb2"), ("descr", "LAGG_UPLINK"), ("laggif", "lagg1"), ("proto", "roundrobin")]
        command = "update lagg 'lagg1' set proto='roundrobin', lacptimeout=none, lagghash=none"
        self.do_module_test(obj, command=command, fields=fields)

    def remove_field(self, laggif, field):
        """remove a field from a LAGG of the fixture, as in a LAGG saved by an older version"""

        def edit(root):
            for lagg in root.findall("laggs/lagg"):
                if lagg.findtext("laggif") == laggif:
                    lagg.remove(lagg.find(field))

        self.edit_config = edit

    def test_lagg_update_missing_failovermaster(self):
        """test that the default failover master, added where it was missing, is saved without recreating the LAGG"""
        self.remove_field("lagg0", "failovermaster")
        obj = dict(laggif="lagg0", descr="LAGG_LAN", members=["ix0", "ix1"], proto="failover")
        fields = [("members", "ix0,ix1"), ("descr", "LAGG_LAN"), ("laggif", "lagg0"), ("proto", "failover"), ("failovermaster", "auto")]
        self.do_module_test(obj, command="update lagg 'lagg0' set failovermaster='auto'", fields=fields)
        self.phpshell.assert_not_called()

    def test_lagg_update_missing_hash(self):
        """test that the default hash, added where it was missing, is saved without recreating the LAGG"""
        self.remove_field("lagg4", "lagghash")
        obj = dict(laggif="lagg4", descr="LAGG_TRUNK", members=["ix2"], proto="loadbalance")
        fields = [("members", "ix2"), ("descr", "LAGG_TRUNK"), ("laggif", "lagg4"), ("proto", "loadbalance"), ("lagghash", "l2,l3,l4")]
        self.do_module_test(obj, command="update lagg 'lagg4' set lagghash='l2,l3,l4'", fields=fields)
        self.phpshell.assert_not_called()

    def test_lagg_update_missing_lacptimeout_not_default(self):
        """test that an option added where it was missing recreates the LAGG when it is not the default"""
        self.remove_field("lagg1", "lacptimeout")
        obj = dict(laggif="lagg1", descr="LAGG_UPLINK", members=["igb1", "igb2"], proto="lacp", lacptimeout="fast", lagghash="l2,l3")
        fields = [("members", "igb1,igb2"), ("descr", "LAGG_UPLINK"), ("laggif", "lagg1"), ("proto", "lacp"), ("lagghash", "l2,l3"), ("lacptimeout", "fast")]
        self.do_module_test(obj, command="update lagg 'lagg1' set lacptimeout='fast'", fields=fields)
        self.assert_applied({"configure": dict(fields)})

    def test_lagg_update_diff(self):
        """test the diff of an update"""
        result = self.run_module(dict(laggif="lagg1", descr="LAGG_UPLINK", members=["igb1", "igb2"], proto="lacp", lagghash="l2"), changed=True)
        before = dict(members="igb1,igb2", descr="LAGG_UPLINK", laggif="lagg1", proto="lacp", lacptimeout="fast", lagghash="l2,l3")
        self.assertEqual(result["diff"], dict(before=before, after=dict(before, lacptimeout="slow", lagghash="l2")))

    def test_lagg_update_applies_assigned_interface_and_vlans(self):
        """test that an update reconfigures the LAGG, its interface and its VLANs"""
        obj = dict(laggif="lagg0", descr="LAGG_LAN", members=["ix0", "ix1"], proto="failover", failovermaster="auto")
        fields = [("members", "ix0,ix1"), ("descr", "LAGG_LAN"), ("laggif", "lagg0"), ("proto", "failover"), ("failovermaster", "auto")]
        self.do_module_test(obj, command="update lagg 'lagg0' set failovermaster='auto'", fields=fields)
        self.assert_applied(
            {"configure": dict(fields)},
            "$laggif = interface_lagg_configure($lagg);",
            "$confif = convert_real_interface_to_friendly_interface_name($laggif);",
            "interface_vlan_configure($vlan);",
            'convert_real_interface_to_friendly_interface_name($vlan["vlanif"])',
            "interface_configure($confif);",
        )

    def test_lagg_update_apply_failure(self):
        """test that a failed apply is reported, the configuration being saved"""
        self.phpshell.return_value = (1, "", "Could not configure LAGG interface lagg2\n")
        args = dict(laggif="lagg2", descr="LAGG_UNUSED", members=["em0", "em1"], proto="none")
        result = self.run_module(args, failed=True, msg="LAGG configuration was saved, but pfSense could not apply it")
        self.assertTrue(result["changed"])
        self.assertTrue(os.path.exists(self.backup_file))

    ##############
    # delete
    #
    def test_lagg_delete(self):
        """test deleting a LAGG"""
        self.do_module_test(dict(laggif="lagg2"), delete=True, command="delete lagg 'lagg2'")
        self.assert_applied({"remove": "lagg2"}, "pfSense_interface_destroy($laggif);")
        self.php.assert_not_called()

    def test_lagg_delete_by_descr(self):
        """test deleting a LAGG found by its description"""
        self.do_module_test(dict(descr="LAGG_UNUSED"), delete=True, command="delete lagg 'lagg2'")

    def test_lagg_delete_check_mode(self):
        """test that check mode reports the deletion without writing or applying it"""
        result = self.run_module(dict(laggif="lagg2", state="absent", _ansible_check_mode=True), changed=True)
        self.assertEqual(result["commands"], ["delete lagg 'lagg2'"])
        self.assertEqual(result["diff"]["before"], dict(members="em0,em1", descr="LAGG_UNUSED", laggif="lagg2", proto="roundrobin"))
        self.assertFalse(os.path.exists(self.backup_file))
        self.phpshell.assert_not_called()

    def test_lagg_delete_missing(self):
        """test deleting a LAGG that does not exist"""
        self.do_module_test(dict(laggif="lagg3"), delete=True, changed=False)

    def test_lagg_delete_assigned(self):
        """test that a LAGG assigned to an interface cannot be deleted"""
        msg = "LAGG lagg1 cannot be deleted because it is still being used by interface UPLINK."
        self.do_module_test(dict(laggif="lagg1"), delete=True, failed=True, msg=msg)
        self.phpshell.assert_not_called()

    def test_lagg_delete_assigned_disabled(self):
        """test that a LAGG assigned to a disabled interface cannot be deleted"""

        def assign_lagg2(root):
            root.find("interfaces/opt3/if").text = "lagg2"

        self.edit_config = assign_lagg2
        msg = "LAGG lagg2 cannot be deleted because it is still being used by interface SPARE."
        self.do_module_test(dict(laggif="lagg2"), delete=True, failed=True, msg=msg)

    def test_lagg_delete_vlan_parent(self):
        """test that a LAGG with a VLAN cannot be deleted"""
        msg = "LAGG lagg4 cannot be deleted because it is still being used by VLAN lagg4.20."
        self.do_module_test(dict(laggif="lagg4"), delete=True, failed=True, msg=msg)

    def test_lagg_delete_qinq_parent(self):
        """test that a LAGG with a QinQ cannot be deleted"""
        msg = "LAGG lagg5 cannot be deleted because it is still being used by QinQ lagg5.200."
        self.do_module_test(dict(laggif="lagg5"), delete=True, failed=True, msg=msg)

    def test_lagg_delete_ppp_port(self):
        """test that a LAGG used by a PPP cannot be deleted"""
        msg = "LAGG lagg6 cannot be deleted because it is still being used by PPP pppoe1."
        self.do_module_test(dict(laggif="lagg6"), delete=True, failed=True, msg=msg)

    ##############
    # validation
    #
    def check_failure(self, msg, **args):
        obj = dict(laggif="lagg3", members=["ix4", "ix5"], proto="failover")
        obj.update(args)
        # None leaves the option out
        self.do_module_test(dict((key, value) for key, value in obj.items() if value is not None), failed=True, msg=msg)
        self.phpshell.assert_not_called()

    def test_lagg_member_not_physical(self):
        """test that members must be physical interfaces of the system"""
        for member in ("ix9", "lagg2", "igb4.30"):
            with self.subTest(member=member):
                self.check_failure("{0} is not a physical interface of this system.".format(member), members=["ix4", member])

    def test_lagg_member_configured_lagg(self):
        """test that a configured LAGG cannot be a member, though get_interface_list() keeps those numbered from 10"""

        def add_lagg12(root):
            lagg = ET.SubElement(root.find("laggs"), "lagg")
            for tag, text in (("members", "em3"), ("descr", ""), ("laggif", "lagg12"), ("proto", "none")):
                ET.SubElement(lagg, tag).text = text

        self.edit_config = add_lagg12
        self.php.return_value["ports"].append("lagg12")
        self.php.return_value["interfaces"].append("lagg12")
        self.check_failure("lagg12 is not a physical interface of this system.", members=["ix4", "lagg12"])

    def test_lagg_member_assigned(self):
        """test that an assigned interface cannot be a member"""
        self.check_failure("igb0 cannot be a LAGG member because it is used by interface WAN.", members=["igb0"])

    def test_lagg_member_assigned_disabled(self):
        """test that an interface assigned to a disabled interface cannot be a member"""
        self.check_failure("igb3 cannot be a LAGG member because it is used by interface SPARE.", members=["igb3"])

    def test_lagg_member_of_another_lagg(self):
        """test that a member of another LAGG cannot be a member"""
        self.check_failure("ix1 cannot be a LAGG member because it is used by LAGG lagg0.", members=["ix4", "ix1"])
        self.check_failure("ix1 cannot be a LAGG member because it is used by LAGG lagg0.", laggif="lagg2", members=["em0", "ix1"])

    def test_lagg_member_vlan_parent(self):
        """test that the parent of a VLAN cannot be a member"""
        self.check_failure("igb4 cannot be a LAGG member because it is used by VLAN igb4.30.", members=["igb4"])

    def test_lagg_member_qinq_parent(self):
        """test that the parent of a QinQ cannot be a member"""
        self.check_failure("igb5 cannot be a LAGG member because it is used by QinQ igb5.100.", members=["igb5"])

    def test_lagg_member_ppp_port(self):
        """test that the port of a PPP cannot be a member"""
        self.check_failure("igb6 cannot be a LAGG member because it is used by PPP pppoe0.", members=["igb6"])

    def test_lagg_member_twice(self):
        """test that a member cannot be listed twice"""
        self.check_failure("ix4 is listed more than once in members.", members=["ix4", "ix5", "ix4"])

    def test_lagg_members_empty(self):
        """test that a LAGG needs members"""
        self.check_failure("members must contain at least one interface.", members=[])

    def test_lagg_proto_required(self):
        """test that a LAGG needs a protocol"""
        self.check_failure("state is present but all of the following are missing: proto", proto=None)

    def test_lagg_failovermaster_not_member(self):
        """test that the failover master must be a member"""
        self.check_failure("failovermaster must be auto or one of the members.", failovermaster="ix3")

    def test_lagg_options_of_other_protos(self):
        """test that the options of other protocols are refused"""
        self.check_failure("failovermaster can only be set when proto is failover.", proto="lacp", failovermaster="ix4")
        self.check_failure("lacptimeout can only be set when proto is lacp.", lacptimeout="slow")
        self.check_failure("lacptimeout can only be set when proto is lacp.", proto="loadbalance", lacptimeout="fast")
        self.check_failure("lagghash can only be set when proto is lacp or loadbalance.", proto="roundrobin", lagghash="l2")

    def test_lagg_laggif_invalid(self):
        """test that laggif must be a LAGG interface name"""
        for laggif in ("lagg01", "LAGG3", "igb0", "lagg", "lagg3.10"):
            with self.subTest(laggif=laggif):
                self.check_failure("laggif must be a LAGG interface name such as lagg0.", laggif=laggif)

    def test_lagg_identity_required(self):
        """test that laggif or descr must identify the LAGG"""
        self.check_failure("laggif or descr must be set to identify the LAGG.", laggif=None)
        self.check_failure("laggif or descr must be set to identify the LAGG.", laggif=None, descr="")
        self.do_module_test(dict(), delete=True, failed=True, msg="laggif or descr must be set to identify the LAGG.")

    def test_lagg_descr_ambiguous(self):
        """test that a description shared by several LAGGs cannot identify one"""
        msg = "Found multiple LAGGs with description 'LAGG_SHARED'. Set laggif to choose one."
        self.check_failure(msg, laggif=None, descr="LAGG_SHARED", members=["ix3"], proto="none")
        self.do_module_test(dict(descr="LAGG_SHARED"), delete=True, failed=True, msg=msg)
