# Copyright: (c) 2024, David Rosado <davidrosza0@gmail.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import pytest
import sys
import xml.etree.ElementTree as ET

if sys.version_info < (2, 7):
    pytestmark = pytest.mark.skip("pfSense Ansible modules require Python >= 2.7")

from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args
from ansible_collections.pfsensible.core.plugins.modules import pfsense_dhcp_server
from ansible_collections.pfsensible.core.plugins.modules.pfsense_dhcp_server import PFSenseDHCPServerModule
from .pfsense_module import TestPFSenseModule

REDACTED = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"


class TestPFSenseDHCPServerModule(TestPFSenseModule):
    module = pfsense_dhcp_server

    def __init__(self, *args, **kwargs):
        super(TestPFSenseDHCPServerModule, self).__init__(*args, **kwargs)
        self.config_file = "pfsense_dhcp_server_config.xml"
        self.pfmodule = PFSenseDHCPServerModule

    def check_target_elt(self, obj, target_elt, target_idx=-1):
        """test the xml definition"""
        # self.check_param_equal(obj, target_elt, 'interface')
        self.check_param_bool(obj, target_elt, "enable")
        self.check_param_equal(obj, target_elt, "range_from", xml_field="range/from")
        self.check_param_equal(obj, target_elt, "range_to", xml_field="range/to")
        self.check_param_equal(obj, target_elt, "failover_peerip")
        self.check_param_equal(obj, target_elt, "defaultleasetime")
        self.check_param_equal(obj, target_elt, "maxleasetime")
        self.check_param_equal(obj, target_elt, "netmask")
        self.check_param_equal(obj, target_elt, "gateway")
        self.check_param_equal(obj, target_elt, "domain")
        self.check_param_equal(obj, target_elt, "domainsearchlist")
        self.check_param_equal(obj, target_elt, "ddnsdomain")
        self.check_param_equal(obj, target_elt, "ddnsdomainprimary")
        self.check_param_equal(obj, target_elt, "ddnsdomainkeyname")
        self.check_param_equal(obj, target_elt, "ddnsdomainkeyalgorithm", default="hmac-md5")
        self.check_param_equal(obj, target_elt, "ddnsdomainkey")
        self.check_param_equal(obj, target_elt, "mac_allow")
        self.check_param_equal(obj, target_elt, "mac_deny")
        self.check_param_equal(obj, target_elt, "tftp")
        self.check_param_equal(obj, target_elt, "ldap")
        if "netboot" in obj:
            self.check_param_bool(obj, target_elt, "netboot")
        self.check_param_equal(obj, target_elt, "nextserver")
        self.check_param_equal(obj, target_elt, "filename")
        self.check_param_equal(obj, target_elt, "filename32")
        self.check_param_equal(obj, target_elt, "filename64")
        self.check_param_equal(obj, target_elt, "rootpath")
        self.check_param_equal(obj, target_elt, "numberoptions")

    def get_target_elt(self, obj, absent=False, module_result=None):
        """get the generated xml definition"""
        root_elt = self.assert_find_xml_elt(self.xml_result, "dhcpd")
        return root_elt.find(obj["interface"])

    ##############
    # tests
    #
    def test_dhcp_server_create(self):
        """test creation of a new DHCP server"""
        obj = dict(
            interface="opt2",
            enable=True,
            range_from="172.16.0.100",
            range_to="172.16.0.199",
            defaultleasetime=86400,
            maxleasetime=172800,
            domain="opt2.example.com",
        )
        command_as_list = [
            "create dhcp_server 'opt2', enable=True, range_from='172.16.0.100', ",
            "range_to='172.16.0.199', failover_peerip='', defaultleasetime='86400', ",
            "maxleasetime='172800', netmask='', gateway='', domain='opt2.example.com', ",
            "domainsearchlist='', ddnsdomain='', ddnsdomainprimary='', ddnsdomainkeyname='', ",
            "ddnsdomainkeyalgorithm='hmac-md5', ddnsdomainkey='', mac_allow='', mac_deny='', ",
            "ddnsclientupdates='allow', tftp='', ldap='', nextserver='', filename='', filename32='', ",
            "filename64='', rootpath='', numberoptions=''",
        ]
        command = "".join(command_as_list)
        self.do_module_test(obj, command=command)

    def test_dhcp_server_update(self):
        """test updating an existing DHCP server"""
        obj = dict(interface="lan", enable=True, range_from="192.168.1.50", range_to="192.168.1.150", domain="updated.example.com")
        command_as_list = [
            "update dhcp_server 'lan' set , range_from='192.168.1.50', range_to='192.168.1.150', ",
            "defaultleasetime='', maxleasetime='', domain='updated.example.com'",
        ]
        command = "".join(command_as_list)
        self.do_module_test(obj, command=command)

    def test_mac_lists_are_saved_as_csv_and_converge(self):
        params = dict(
            interface="opt2",
            range_from="172.16.0.100",
            range_to="172.16.0.199",
            mac_allow=["02:00:00:00:00:01", "02:00:00:00:00:02"],
            mac_deny=["02:00:00:00:00:03", "02:00:00:00:00:04"],
        )
        self.load_fixtures()
        with set_module_args(params):
            result = self.changed(True)
        server = ET.parse(self.tmp_file).find("dhcpd/opt2")
        for name in ("mac_allow", "mac_deny"):
            expected = ",".join(params[name])
            self.assertEqual([element.text for element in server.findall(name)], [expected])
            self.assertEqual(result["diff"]["after"][name], expected)

        self.phpshell.reset_mock()
        with set_module_args(params):
            self.assertEqual(self.changed(False)["commands"], [])
        self.phpshell.assert_not_called()

    def test_mac_lists_replace_repeated_xml_elements(self):
        allowed = ["02:00:00:00:00:01", "02:00:00:00:00:02"]
        denied = ["02:00:00:00:00:03", "02:00:00:00:00:04"]
        self.load_fixtures()
        tree = ET.parse(self.tmp_file)
        server = tree.find("dhcpd/lan")
        for name, addresses in (("mac_allow", allowed), ("mac_deny", denied)):
            server.find(name).text = addresses[0]
            ET.SubElement(server, name).text = addresses[1]
        tree.write(self.tmp_file, encoding="utf-8")

        params = dict(interface="lan", range_from="192.168.1.50", range_to="192.168.1.150", mac_allow=allowed)
        with set_module_args(params):
            result = self.changed(True)
        self.assertEqual(result["diff"]["before"]["mac_allow"], allowed)
        self.assertEqual(result["diff"]["before"]["mac_deny"], denied)
        server = ET.parse(self.tmp_file).find("dhcpd/lan")
        self.assertEqual([element.text for element in server.findall("mac_allow")], [",".join(allowed)])
        self.assertEqual([element.text for element in server.findall("mac_deny")], [None])
        with set_module_args(dict(params, mac_deny=[])):
            self.assertEqual(self.changed(False)["commands"], [])

    def test_dhcp_server_update_disable_denyunknown(self):
        """test disabling denyunknown from an existing DHCP server"""
        obj = dict(
            interface="opt1",
            enable=True,
            range_from="10.0.0.100",
            range_to="10.0.0.199",
            denyunknown="disabled",
        )
        command_as_list = ["update dhcp_server 'opt1' set , ", "defaultleasetime='', maxleasetime='', domain='', denyunknown=none"]
        command = "".join(command_as_list)
        self.do_module_test(obj, command=command)

    def test_dhcp_server_delete(self):
        """test deletion of a DHCP server"""
        obj = dict(interface="opt1", state="absent")
        command = "delete dhcp_server 'opt1'"
        self.do_module_test(obj, command=command, delete=True)

    def load_fixtures_with_ddns_keys(self, interface, server_key, map_keys):
        """load the fixtures, with dynamic DNS keys on a server and on its static mappings"""
        self.load_fixtures()
        tree = ET.parse(self.tmp_file)
        server = tree.find("dhcpd/" + interface)
        server.find("ddnsdomainkey").text = server_key
        for idx, map_key in enumerate(map_keys):
            staticmap = ET.SubElement(server, "staticmap")
            ET.SubElement(staticmap, "mac").text = "02:00:00:00:00:0{0}".format(idx)
            ET.SubElement(staticmap, "ddnsdomainkey").text = map_key
        tree.write(self.tmp_file, encoding="utf-8")

    def test_dhcp_server_diff_hides_ddns_keys(self):
        """test that the diff hides the dynamic DNS keys and only shows whether the key of the server changes"""
        map_keys = ["bWFwLWtleS0x", "bWFwLWtleS0y"]
        self.load_fixtures_with_ddns_keys("lan", "c2VydmVyLWtleQ==", map_keys)
        params = dict(interface="lan", range_from="192.168.1.50", range_to="192.168.1.150", _ansible_diff=True)
        for ddnsdomainkey, before in (("c2VydmVyLWtleQ==", REDACTED), ("bmV3LWtleQ==", "(previous value)")):
            with set_module_args(dict(params, ddnsdomainkey=ddnsdomainkey)):
                result = self.changed(True)
            for key in ["c2VydmVyLWtleQ=="] + map_keys:
                self.assertNotIn(key, repr(result))
            self.assertEqual(result["diff"]["before"]["ddnsdomainkey"], before)
            self.assertEqual(result["diff"]["after"]["ddnsdomainkey"], REDACTED)
            for side in ("before", "after"):
                self.assertEqual([staticmap["ddnsdomainkey"] for staticmap in result["diff"][side]["staticmap"]], [REDACTED, REDACTED])
        self.assertEqual([staticmap.findtext("ddnsdomainkey") for staticmap in ET.parse(self.tmp_file).findall("dhcpd/lan/staticmap")], map_keys)

    def test_dhcp_server_delete_diff_hides_ddns_keys(self):
        """test that the diff of a deletion hides the dynamic DNS keys"""
        self.load_fixtures_with_ddns_keys("opt1", "c2VydmVyLWtleQ==", ["bWFwLWtleS0x"])
        with set_module_args(dict(interface="opt1", state="absent", _ansible_diff=True)):
            result = self.changed(True)
        for key in ("c2VydmVyLWtleQ==", "bWFwLWtleS0x"):
            self.assertNotIn(key, repr(result))
        self.assertEqual(result["diff"]["before"]["ddnsdomainkey"], REDACTED)
        self.assertEqual(result["diff"]["before"]["staticmap"]["ddnsdomainkey"], REDACTED)

    def test_dhcp_server_diff_hides_omapi_and_pool_keys(self):
        """test that the diff of an update and of a deletion hides the OMAPI key and the dynamic DNS keys of the pools"""
        self.load_fixtures()
        tree = ET.parse(self.tmp_file)
        server = tree.find("dhcpd/lan")
        ET.SubElement(server, "omapi_port").text = "7911"
        ET.SubElement(server, "omapi_key").text = "b21hcGkta2V5"
        for idx in range(2):
            pool = ET.SubElement(server, "pool")
            ET.SubElement(pool, "ddnsdomainkey").text = "cG9vbC1rZXk{0}".format(idx)
        tree.write(self.tmp_file, encoding="utf-8")
        secrets = ("b21hcGkta2V5", "cG9vbC1rZXk")
        with set_module_args(dict(interface="lan", range_from="192.168.1.50", range_to="192.168.1.150", _ansible_diff=True)):
            result = self.changed(True)
        for secret in secrets:
            self.assertNotIn(secret, repr(result))
        for side in ("before", "after"):
            self.assertEqual(result["diff"][side]["omapi_key"], REDACTED)
            self.assertEqual([pool["ddnsdomainkey"] for pool in result["diff"][side]["pool"]], [REDACTED, REDACTED])
        self.assertEqual(ET.parse(self.tmp_file).findtext("dhcpd/lan/omapi_key"), "b21hcGkta2V5")
        with set_module_args(dict(interface="lan", state="absent", _ansible_diff=True)):
            result = self.changed(True)
        for secret in secrets:
            self.assertNotIn(secret, repr(result))
        self.assertEqual(result["diff"]["before"]["omapi_key"], REDACTED)

    def test_dhcp_server_create_invalid_interface(self):
        """test creation with an invalid interface"""
        obj = dict(interface="invalid_interface", enable=True, range_from="192.168.1.100", range_to="192.168.1.200")
        self.do_module_test(obj, failed=True, msg="The specified interface invalid_interface is not a valid logical interface or cannot be mapped to one")

    def test_dhcp_server_create_invalid_range(self):
        """test creation with an invalid IP range"""
        interface = "lan"
        obj = dict(interface=interface, enable=True, range_from="192.168.1.200", range_to="192.168.1.100")
        self.do_module_test(obj, failed=True, msg=f"The interface {interface} must have a valid IP range pool")

    def test_dhcp_server_create_with_options(self):
        """test creation with additional DHCP options"""
        obj = dict(
            interface="opt2",
            enable=True,
            range_from="172.16.0.50",
            range_to="172.16.0.150",
            defaultleasetime=43200,
            maxleasetime=86400,
            domain="opt1.example.com",
            ddnsdomain="ddns.example.com",
            ddnsdomainprimary="172.16.0.60",
            tftp="172.16.0.63",
            disablepingcheck=True,
            winsserver=["172.16.0.80", "172.16.0.90"],
        )
        command_as_list = [
            "create dhcp_server 'opt2', enable=True, range_from='172.16.0.50', ",
            "range_to='172.16.0.150', failover_peerip='', defaultleasetime='43200', ",
            "maxleasetime='86400', netmask='', gateway='', domain='opt1.example.com', ",
            "domainsearchlist='', ddnsdomain='ddns.example.com', ddnsdomainprimary='172.16.0.60', ",
            "ddnsdomainkeyname='', ddnsdomainkeyalgorithm='hmac-md5', ddnsdomainkey='', ",
            "mac_allow='', mac_deny='', ddnsclientupdates='allow', tftp='172.16.0.63', ldap='', ",
            "nextserver='', filename='', filename32='', filename64='', rootpath='', numberoptions=''",
        ]
        command = "".join(command_as_list)
        self.do_module_test(obj, command=command)

    def test_dhcp_server_create_with_netboot(self):
        """test creation with network booting"""
        obj = dict(
            interface="opt2",
            enable=True,
            range_from="172.16.0.100",
            range_to="172.16.0.199",
            netboot=True,
            nextserver="172.16.0.10",
            filename="ipxe.efi",
        )
        command_as_list = [
            "create dhcp_server 'opt2', enable=True, range_from='172.16.0.100', ",
            "range_to='172.16.0.199', failover_peerip='', defaultleasetime='', ",
            "maxleasetime='', netmask='', gateway='', domain='', ",
            "domainsearchlist='', ddnsdomain='', ddnsdomainprimary='', ddnsdomainkeyname='', ",
            "ddnsdomainkeyalgorithm='hmac-md5', ddnsdomainkey='', mac_allow='', mac_deny='', ",
            "ddnsclientupdates='allow', tftp='', ldap='', netboot=True, nextserver='172.16.0.10', ",
            "filename='ipxe.efi', filename32='', filename64='', rootpath='', numberoptions=''",
        ]
        command = "".join(command_as_list)
        self.do_module_test(obj, command=command)

    def test_dhcp_server_update_enable_netboot(self):
        """test enabling network booting on an existing DHCP server"""
        obj = dict(
            interface="lan",
            enable=True,
            range_from="192.168.1.100",
            range_to="192.168.1.199",
            defaultleasetime=86400,
            maxleasetime=172800,
            netboot=True,
        )
        command = "update dhcp_server 'lan' set , netboot=True"
        self.do_module_test(obj, command=command)

    def test_dhcp_server_update_disable_netboot(self):
        """test disabling network booting on an existing DHCP server"""
        obj = dict(
            interface="opt1",
            enable=True,
            range_from="10.0.0.100",
            range_to="10.0.0.199",
            defaultleasetime=86400,
            maxleasetime=172800,
            domain="opt1.example.com",
            denyunknown="enabled",
            netboot=False,
        )
        command = "update dhcp_server 'opt1' set , netboot=False"
        self.do_module_test(obj, command=command)

    def test_dhcp_server_update_keep_netboot(self):
        """test that network booting is left as it is when netboot is not set"""
        obj = dict(
            interface="opt1",
            enable=True,
            range_from="10.0.0.100",
            range_to="10.0.0.199",
            defaultleasetime=86400,
            maxleasetime=172800,
            domain="opt1.example.com",
            denyunknown="enabled",
        )
        self.do_module_test(obj, changed=False)
