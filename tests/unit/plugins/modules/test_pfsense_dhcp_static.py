# Copyright: (c) 2023 Orion Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import xml.etree.ElementTree as ET

from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args
from ansible_collections.pfsensible.core.plugins.modules import pfsense_dhcp_static
from ansible_collections.pfsensible.core.plugins.module_utils.dhcp_static import PFSenseDHCPStaticModule
from .pfsense_module import TestPFSenseModule

MAPPING = dict(name="dhcphostid", macaddr="ab:ab:ab:ab:ab:ab", ipaddr="10.0.0.100", hostname="dhcphostname", netif="opt1")


class TestPFSenseDHCPStaticModule(TestPFSenseModule):
    module = pfsense_dhcp_static

    def __init__(self, *args, **kwargs):
        super(TestPFSenseDHCPStaticModule, self).__init__(*args, **kwargs)
        self.config_file = "pfsense_dhcp_static_config.xml"
        self.pfmodule = PFSenseDHCPStaticModule

    def check_target_elt(self, obj, target_elt, target_idx=-1):
        """test the xml definition"""
        # checking destination address and ports
        self.check_param_equal(obj, target_elt, "name", xml_field="cid")
        self.check_param_equal(obj, target_elt, "macaddr", xml_field="mac")
        # Forced options
        for option in [
            "ipaddr",
            "hostname",
            "descr",
            "filename",
            "rootpath",
            "defaultleasetime",
            "maxleasetime",
            "gateway",
            "domain",
            "domainsearchlist",
            "ddnsdomain",
            "ddnsdomainprimary",
            "ddnsdomainsecondary",
            "ddnsdomainkeyname",
            "ddnsdomainkeyalgorithm",
            "ddnsdomainkey",
            "tftp",
            "ldap",
            "nextserver",
            "filename32",
            "filename64",
            "filename32arm",
            "filename64arm",
            "uefihttpboot",
            "numberoptions",
        ]:
            self.check_param_equal_or_present(obj, target_elt, option)
        # Non-forced options
        for option in ["winsserver", "dnsserver", "ntpserver"]:
            self.check_param_equal(obj, target_elt, option)
        # Defaulted options
        self.check_param_equal(obj, target_elt, "ddnsdomainkeyalgorithm", default="hmac-md5")

    def get_target_elt(self, obj, absent=False, module_result=None):
        """get the generated xml definition"""
        dhcpd_elt = self.assert_find_xml_elt(self.xml_result, "dhcpd")
        root_elt = None
        for e in dhcpd_elt:
            if "netif" not in obj or (module_result is not None and e.tag == module_result["netif"]):
                if e.find("enable") is not None:
                    root_elt = e
                    break

        result = []
        if root_elt is not None:
            if "name" in obj and "macaddr" in obj:
                result = root_elt.findall("staticmap[cid='{0}'][mac='{1}']".format(obj["name"], obj["macaddr"]))
            elif "name" in obj:
                result = root_elt.findall("staticmap[cid='{0}']".format(obj["name"]))
            else:
                result = root_elt.findall("staticmap[mac='{0}']".format(obj["macaddr"]))

        if len(result) == 1:
            return result[0]
        elif len(result) > 1:
            self.fail("Found multiple static maps for cid {0}.".format(obj["name"]))
        else:
            return None

    ##############
    # tests
    #
    def test_dhcp_static_create(self):
        """test"""
        obj = dict(name="test_entry", macaddr="ab:ab:ab:ab:ab:ac", ipaddr="10.0.0.101", netif="opt1")
        command = "create dhcp_static 'test_entry', macaddr='ab:ab:ab:ab:ab:ac', ipaddr='10.0.0.101'"
        self.do_module_test(obj, command=command)

    def test_dhcp_static_creates_lowercase_mac_and_matches_both_cases(self):
        params = dict(name="test_entry", macaddr="AB:AB:AB:AB:AB:AC", ipaddr="10.0.0.101", netif="opt1")
        self.load_fixtures()
        with set_module_args(params):
            result = self.changed(True)
        self.assertEqual(result["diff"]["after"]["mac"], "ab:ab:ab:ab:ab:ac")
        self.assertEqual(result["commands"], ["create dhcp_static 'test_entry', macaddr='ab:ab:ab:ab:ab:ac', ipaddr='10.0.0.101'"])

        self.phpshell.reset_mock()
        for macaddr in ("ab:ab:ab:ab:ab:ac", "AB:AB:AB:AB:AB:AC"):
            with self.subTest(macaddr=macaddr), set_module_args(dict(params, macaddr=macaddr)):
                self.assertEqual(self.changed(False)["commands"], [])
        self.phpshell.assert_not_called()
        maps = ET.parse(self.tmp_file).findall("dhcpd/opt1/staticmap[cid='test_entry']")
        self.assertEqual([mapping.findtext("mac") for mapping in maps], ["ab:ab:ab:ab:ab:ac"])

    def test_dhcp_static_updates_existing_uppercase_mac_in_place(self):
        self.load_fixtures()
        tree = ET.parse(self.tmp_file)
        tree.find("dhcpd/opt1/staticmap[cid='dhcphostid']/mac").text = "AB:AB:AB:AB:AB:AB"
        tree.write(self.tmp_file)

        params = dict(name="dhcphostid", macaddr="ab:ab:ab:ab:ab:ab", ipaddr="10.0.0.100", hostname="dhcphostname", netif="opt1")
        with set_module_args(params):
            result = self.changed(True)
        self.assertEqual(result["diff"]["before"]["mac"], "AB:AB:AB:AB:AB:AB")
        self.assertEqual(result["diff"]["after"]["mac"], "ab:ab:ab:ab:ab:ab")
        self.assertEqual(result["commands"], ["update dhcp_static 'dhcphostid' set macaddr='ab:ab:ab:ab:ab:ab'"])
        maps = ET.parse(self.tmp_file).findall("dhcpd/opt1/staticmap[cid='dhcphostid']")
        self.assertEqual([mapping.findtext("mac") for mapping in maps], ["ab:ab:ab:ab:ab:ab"])

    def test_dhcp_static_create_empty(self):
        """test"""
        obj = dict(name="test_entry", macaddr="ab:ab:ab:ab:ab:ac", ipaddr="10.10.0.101", netif="opt2")
        command = "create dhcp_static 'test_entry', macaddr='ab:ab:ab:ab:ab:ac', ipaddr='10.10.0.101'"
        self.do_module_test(obj, command=command)

    def test_dhcp_static_create_display(self):
        """test create with netif display name"""
        obj = dict(name="test_entry", macaddr="ab:ab:ab:ab:ab:ac", ipaddr="10.0.0.101", netif="pub")
        command = "create dhcp_static 'test_entry', macaddr='ab:ab:ab:ab:ab:ac', ipaddr='10.0.0.101'"
        self.do_module_test(obj, command=command)

    def test_dhcp_static_create_arp_table_static_entry(self):
        """test create with arp_table_static_entry"""
        obj = dict(name="test_entry", macaddr="ab:ab:ab:ab:ab:ab", ipaddr="10.0.0.101", netif="opt1", arp_table_static_entry=True)
        command = "create dhcp_static 'test_entry', macaddr='ab:ab:ab:ab:ab:ab', ipaddr='10.0.0.101', arp_table_static_entry=True"
        self.do_module_test(obj, command=command)

    def test_dhcp_static_update_hostname(self):
        """test that a hostname update is logged"""
        obj = dict(name="dhcphostid", macaddr="ab:ab:ab:ab:ab:ab", ipaddr="10.0.0.100", hostname="newhostname", netif="opt1")
        command = "update dhcp_static 'dhcphostid' set hostname='newhostname'"
        self.do_module_test(obj, command=command)

    def test_dhcp_static_create_wrong_subnet(self):
        """test create with IP address in the wrong subnet"""
        obj = dict(name="test_entry", macaddr="ab:ab:ab:ab:ab:ab", ipaddr="1.2.3.4", netif="opt1")
        self.do_module_test(obj, failed=True, msg="The IP address must lie in the opt1 subnet.")

    def test_dhcp_static_create_no_netif(self):
        """test create with no netif"""
        obj = dict(name="test_entry", macaddr="ab:ab:ab:ab:ab:ab", ipaddr="1.2.3.4")
        self.do_module_test(obj, failed=True, msg="Multiple DHCP servers enabled and no netif specified")

    def test_dhcp_static_create_ifgroup(self):
        """test create with interface group"""
        obj = dict(name="test_entry", macaddr="ab:ab:ab:ab:ab:ab", ipaddr="1.2.3.4", netif="IFGROUP1")
        self.do_module_test(obj, failed=True, msg="DHCP cannot be configured for interface groups")

    def test_dhcp_static_create_invalid_macaddr(self):
        """test create with invalid macaddr"""
        msg = "A valid MAC address must be specified."
        obj = dict(name="test_entry", macaddr="ab:ab:ab:ab:ab:ab:ab", ipaddr="10.10.0.101", netif="opt2")
        self.do_module_test(obj, failed=True, msg=msg)
        obj = dict(name="test_entry", macaddr="ab:ab:ab:ab:ab:hh", ipaddr="10.10.0.101", netif="opt2")
        self.do_module_test(obj, failed=True, msg=msg)

    def test_dhcp_static_delete_macaddr(self):
        params = dict(macaddr="AB:AB:AB:AB:AB:AB", netif="opt1", state="absent")
        self.load_fixtures()
        with set_module_args(params):
            result = self.changed(True)
        self.assertEqual(result["diff"]["before"]["mac"], "ab:ab:ab:ab:ab:ab")
        self.assertEqual(result["commands"], ["delete dhcp_static 'ab:ab:ab:ab:ab:ab' on 'opt1'"])
        self.assertIsNone(ET.parse(self.tmp_file).find("dhcpd/opt1/staticmap[cid='dhcphostid']"))
        with set_module_args(params):
            self.assertEqual(self.changed(False)["commands"], [])

    def test_dhcp_static_delete_name(self):
        """test"""
        obj = dict(name="dhcphostid", netif="opt1", state="absent")
        command = "delete dhcp_static 'dhcphostid' on 'opt1'"
        self.do_module_test(obj, command=command, delete=True)

    def test_dhcp_static_cid_alias(self):
        """the cid alias of name"""
        params = dict((key, value) for key, value in MAPPING.items() if key != "name")
        params["cid"] = MAPPING["name"]
        self.load_fixtures()
        with set_module_args(params):
            self.assertEqual(self.changed(False)["commands"], [])
        with set_module_args(dict(params, hostname="newhostname")):
            self.assertEqual(self.changed(True)["commands"], ["update dhcp_static 'dhcphostid' set hostname='newhostname'"])
