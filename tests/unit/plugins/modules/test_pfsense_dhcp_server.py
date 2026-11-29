# Copyright: (c) 2024, David Rosado <davidrosza0@gmail.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from base64 import b64decode, b64encode
import json
import xml.etree.ElementTree as ET

from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args
from ansible_collections.pfsensible.core.plugins.modules import pfsense_dhcp_server
from ansible_collections.pfsensible.core.plugins.modules.pfsense_dhcp_server import PFSenseDHCPServerModule
from ansible_collections.pfsensible.core.plugins.module_utils.dhcp_common import DHCP_DNS_APPLY_PHP
from .pfsense_module import TestPFSenseModule

REDACTED = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"

LAN = dict(interface="lan", range_from="192.168.1.100", range_to="192.168.1.199", defaultleasetime=86400, maxleasetime=172800)
KEA_CONFIG = {"option-data": [{"name": "tftp-server-name", "data": "tftp.example.org"}]}


def b64(text):
    return b64encode(text.encode()).decode()


def numberoptions_of(elt):
    """the custom DHCP options of a server or mapping element, decoded"""
    return [
        dict(number=int(item.findtext("number")), type=item.findtext("type"), value=b64decode(item.findtext("value") or "").decode())
        for item in elt.findall("numberoptions/item")
    ]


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
        if obj.get("numberoptions"):
            self.assertEqual(numberoptions_of(target_elt), obj["numberoptions"])
        else:
            self.assert_xml_elt_is_none_or_empty(target_elt, "numberoptions")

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

    ##############
    # options added in 0.8.0
    #
    def load_fixtures_with(self, edit):
        """load the fixtures, changed by edit(root)"""
        self.load_fixtures()
        tree = ET.parse(self.tmp_file)
        edit(tree.getroot())
        tree.write(self.tmp_file, encoding="utf-8")

    def run_module(self, params, changed):
        self.phpshell.reset_mock()
        with set_module_args(params):
            return self.changed(changed)

    def server(self, interface="lan"):
        return ET.parse(self.tmp_file).find("dhcpd/" + interface)

    def php_command(self):
        return self.phpshell.call_args[0][0] if self.phpshell.called else None

    @staticmethod
    def set_fields(elt, **fields):
        for name, value in fields.items():
            child = elt.find(name)
            if child is None:
                child = ET.SubElement(elt, name)
            child.text = value

    def test_kea_policies_are_set_and_converge(self):
        """the DNS registration policies are stored as the web GUI stores them"""
        self.load_fixtures()
        params = dict(LAN, dnsregpolicy="enable", earlydnsregpolicy="disable")
        result = self.run_module(params, True)
        self.assertEqual(result["commands"], ["update dhcp_server 'lan' set , dnsregpolicy='enable', earlydnsregpolicy='disable'"])
        self.assertEqual(result["diff"]["after"]["dnsregpolicy"], "enable")
        self.assertEqual((self.server().findtext("dnsregpolicy"), self.server().findtext("earlydnsregpolicy")), ("enable", "disable"))
        self.assertEqual(self.run_module(params, False)["commands"], [])
        self.assertEqual(self.run_module(LAN, False)["commands"], [])
        self.assertEqual(self.server().findtext("dnsregpolicy"), "enable")
        result = self.run_module(dict(LAN, dnsregpolicy="default"), True)
        self.assertEqual(result["commands"], ["update dhcp_server 'lan' set , dnsregpolicy='default'"])
        self.assertEqual(self.server().findtext("dnsregpolicy"), "default")

    def test_kea_neutral_values_write_nothing(self):
        """a value that pfSense reads for a missing field writes nothing when the field is missing or holds it"""
        neutral = dict(
            dnsregpolicy="default",
            earlydnsregpolicy="default",
            ddnsdomainprimaryport="",
            ddnsdomainsecondary="",
            ddnsdomainsecondaryport="",
            filename32arm="",
            filename64arm="",
            uefihttpboot="",
            custom_kea_config={},
        )
        self.load_fixtures()
        self.assertEqual(self.run_module(dict(LAN, **neutral), False)["commands"], [])
        self.assertIsNone(self.server().find("dnsregpolicy"))

        # As the web GUI saves them with Kea, and as an older save left the policies empty
        for policy in ("default", ""):
            stored = dict((name, "" if name not in ("dnsregpolicy", "earlydnsregpolicy") else policy) for name in neutral)
            self.load_fixtures_with(lambda root, stored=stored: self.set_fields(root.find("dhcpd/lan"), **stored))
            self.assertEqual(self.run_module(dict(LAN, **neutral), False)["commands"], [])

    def test_kea_new_fields_are_set_and_cleared(self):
        """the DDNS ports and secondary server, the ARM file names and the UEFI HTTP boot URL"""
        values = dict(
            ddnsdomainprimaryport="5353",
            ddnsdomainsecondary="2001:db8::53",
            ddnsdomainsecondaryport="53",
            filename32arm="arm32.efi",
            filename64arm="arm64.efi",
            uefihttpboot="http://192.168.1.10/boot.efi",
        )
        self.load_fixtures()
        result = self.run_module(dict(LAN, **values), True)
        self.assertEqual(
            result["commands"],
            [
                "update dhcp_server 'lan' set , ddnsdomainprimaryport='5353', ddnsdomainsecondary='2001:db8::53', ddnsdomainsecondaryport='53', "
                "filename32arm='arm32.efi', filename64arm='arm64.efi', uefihttpboot='http://192.168.1.10/boot.efi'"
            ],
        )
        for name, value in values.items():
            self.assertEqual(self.server().findtext(name), value)
        self.assertEqual(self.run_module(dict(LAN, **values), False)["commands"], [])
        self.assertEqual(self.run_module(LAN, False)["commands"], [])

        result = self.run_module(dict(LAN, filename32arm="", uefihttpboot=""), True)
        self.assertEqual(result["commands"], ["update dhcp_server 'lan' set , filename32arm='', uefihttpboot=''"])
        self.assertEqual(self.server().find("filename32arm").text, None)
        self.assertEqual(self.server().findtext("filename64arm"), "arm64.efi")

    def test_kea_new_fields_on_create(self):
        """a new server gets the options given, and no field for the options not set"""
        self.load_fixtures()
        params = dict(
            interface="opt2", range_from="172.16.0.100", range_to="172.16.0.199", dnsregpolicy="enable", filename64arm="arm64.efi", custom_kea_config=KEA_CONFIG
        )
        result = self.run_module(params, True)
        command = result["commands"][0]
        self.assertIn(", dnsregpolicy='enable', ", command)
        self.assertIn(", filename64arm='arm64.efi', ", command)
        self.assertIn(""", custom_kea_config='{"option-data": [{"data": "tftp.example.org", "name": "tftp-server-name"}]}'""", command)
        self.assertNotIn("earlydnsregpolicy", command)
        server = self.server("opt2")
        self.assertEqual(server.findtext("dnsregpolicy"), "enable")
        self.assertIsNone(server.find("earlydnsregpolicy"))
        self.assertIsNone(server.find("filename32arm"))
        self.assertEqual(json.loads(b64decode(server.findtext("custom_kea_config"))), KEA_CONFIG)
        self.assertEqual(self.run_module(params, False)["commands"], [])

    def test_kea_options_kept_when_not_set(self):
        """the options added in 0.8.0 keep the value set in the web GUI when they are not set"""
        stored = dict(
            dnsregpolicy="enable",
            earlydnsregpolicy="disable",
            ddnsdomainprimaryport="5353",
            ddnsdomainsecondary="192.168.1.2",
            ddnsdomainsecondaryport="5353",
            filename32arm="arm32.efi",
            filename64arm="arm64.efi",
            uefihttpboot="http://192.168.1.10/boot.efi",
            custom_kea_config=b64(json.dumps(KEA_CONFIG)),
        )
        self.load_fixtures_with(lambda root: self.set_fields(root.find("dhcpd/lan"), **stored))
        self.assertEqual(self.run_module(LAN, False)["commands"], [])
        for name, value in stored.items():
            self.assertEqual(self.server().findtext(name), value)

    def test_custom_kea_config(self):
        """the custom Kea configuration is stored base64 encoded, and compared as a JSON object"""
        self.load_fixtures()
        result = self.run_module(dict(LAN, custom_kea_config=KEA_CONFIG), True)
        self.assertEqual(
            result["commands"],
            ["""update dhcp_server 'lan' set , custom_kea_config='{"option-data": [{"data": "tftp.example.org", "name": "tftp-server-name"}]}'"""],
        )
        self.assertEqual(self.server().findtext("custom_kea_config"), b64(json.dumps(KEA_CONFIG, indent=4)))
        self.assertEqual(self.run_module(dict(LAN, custom_kea_config=KEA_CONFIG), False)["commands"], [])

        # Text typed in the web GUI, with another layout and another key order
        typed = '{"option-data":[{"data":"tftp.example.org","name":"tftp-server-name"}]}'
        self.load_fixtures_with(lambda root: self.set_fields(root.find("dhcpd/lan"), custom_kea_config=b64(typed)))
        self.assertEqual(self.run_module(dict(LAN, custom_kea_config=KEA_CONFIG), False)["commands"], [])
        self.assertEqual(self.server().findtext("custom_kea_config"), b64(typed))

        # true and 1 are the same in Python, not in JSON
        self.load_fixtures_with(lambda root: self.set_fields(root.find("dhcpd/lan"), custom_kea_config=b64('{"valid-lifetime": 1}')))
        self.run_module(dict(LAN, custom_kea_config={"valid-lifetime": True}), True)
        self.assertEqual(json.loads(b64decode(self.server().findtext("custom_kea_config"))), {"valid-lifetime": True})

        result = self.run_module(dict(LAN, custom_kea_config={}), True)
        self.assertEqual(result["commands"], ["update dhcp_server 'lan' set , custom_kea_config='{}'"])
        self.assertIsNotNone(self.server().find("custom_kea_config"))
        self.assertIsNone(self.server().find("custom_kea_config").text)

    def test_custom_kea_config_unreadable(self):
        """a stored value that is not base64 encoded JSON is replaced"""
        self.load_fixtures_with(lambda root: self.set_fields(root.find("dhcpd/lan"), custom_kea_config="not base64!"))
        result = self.run_module(dict(LAN, custom_kea_config=KEA_CONFIG), True)
        self.assertEqual(result["diff"]["before"]["custom_kea_config"], "not base64!")
        self.assertEqual(json.loads(b64decode(self.server().findtext("custom_kea_config"))), KEA_CONFIG)

    def test_custom_kea_config_not_an_object(self):
        """the web GUI wants a JSON object"""
        self.load_fixtures()
        with set_module_args(dict(LAN, custom_kea_config='["option-data"]')):
            result = self.failed()
        self.assertIn("custom_kea_config", result["msg"])

    def test_numberoptions(self):
        """the custom DHCP options are stored as items, with base64 encoded values"""
        options = [
            dict(number=66, type="text", value="tftp.example.org"),
            dict(number=150, type="ip-address", value="192.168.1.10"),
            dict(number=252, value="http://wpad.example.org/wpad.dat"),
        ]
        expected = [dict(number=option["number"], type=option.get("type", "text"), value=option["value"]) for option in options]
        self.load_fixtures()
        result = self.run_module(dict(LAN, numberoptions=options), True)
        self.assertEqual(result["commands"], ["update dhcp_server 'lan' set , numberoptions=" + json.dumps(expected)])
        self.assertEqual(numberoptions_of(self.server()), expected)
        self.assertEqual(self.server().findtext("numberoptions/item/value"), b64("tftp.example.org"))
        self.assertEqual(self.run_module(dict(LAN, numberoptions=options), False)["commands"], [])
        result = self.run_module(dict(LAN, numberoptions=options[:1]), True)
        self.assertEqual(result["commands"], ["update dhcp_server 'lan' set , numberoptions=" + json.dumps(expected[:1])])
        self.assertEqual(numberoptions_of(self.server()), expected[:1])

        result = self.run_module(dict(LAN, numberoptions=[]), True)
        self.assertEqual(result["commands"], ["update dhcp_server 'lan' set , numberoptions=''"])
        self.assertEqual(numberoptions_of(self.server()), [])
        self.assertIsNotNone(self.server().find("numberoptions"))
        self.run_module(dict(LAN, numberoptions=options), True)
        self.assertEqual(self.run_module(LAN, True)["commands"], ["update dhcp_server 'lan' set , numberoptions=''"])

    def test_numberoptions_checks(self):
        """the custom DHCP options are checked as the web GUI checks them"""
        valid = [
            dict(number=1, type="string", value='"quoted"'),
            dict(number=2, type="string", value="01:ab:CD"),
            dict(number=3, type="boolean", value="off"),
            dict(number=4, type="unsigned integer 8", value="1e2"),
            dict(number=5, type="signed integer 16", value="-32768"),
            dict(number=6, type="unsigned integer 32", value="4294967295"),
            dict(number=7, type="ip-address", value="host.example.org"),
            dict(number=8, type="ip-address", value="host.example."),
            dict(number=254, type="text", value=""),
        ]
        self.load_fixtures()
        self.run_module(dict(LAN, numberoptions=valid), True)
        self.assertEqual(numberoptions_of(self.server()), valid)

        uint8 = "Unsigned 8-bit integer type must be a number in the range 0 to 255."
        sint32 = "Signed 32-bit integer type must be a number in the range -2147483648 to 2147483647."
        for option, msg in (
            (dict(number=0), "The DHCP option must be a number between 1 and 254."),
            (dict(number=255), "The DHCP option must be a number between 1 and 254."),
            (dict(number=1, value='say "hi"'), "Text type cannot include quotation marks."),
            (dict(number=1, type="string", value="unquoted"), "String type must be enclosed in quotes"),
            (dict(number=1, type="string", value="01:2"), "String type must be enclosed in quotes"),
            (dict(number=1, type="boolean", value="yes"), "Boolean type must be true, false, on, or off."),
            (dict(number=1, type="unsigned integer 8", value="256"), uint8),
            (dict(number=1, type="unsigned integer 8", value="-1"), uint8),
            (dict(number=1, type="unsigned integer 8", value="ten"), uint8),
            (dict(number=1, type="unsigned integer 16", value="65536"), "Unsigned 16-bit integer type must be a number in the range 0 to 65535."),
            (dict(number=1, type="signed integer 8", value="-129"), "Signed 8-bit integer type must be a number in the range -128 to 127."),
            (dict(number=1, type="signed integer 32", value="2147483648"), sint32),
            (dict(number=1, type="ip-address", value="not a host"), "IP address or host type must be an IP address or host name."),
            # is_hostname() refuses a single label with a trailing dot
            (dict(number=1, type="ip-address", value="host."), "IP address or host type must be an IP address or host name."),
        ):
            with self.subTest(option=option):
                self.load_fixtures()
                with set_module_args(dict(LAN, numberoptions=[option])):
                    result = self.failed()
                self.assertTrue(result["msg"].startswith(msg), result["msg"])

    def test_ddns_checks(self):
        """the DDNS ports and secondary server are checked as the web GUI checks them"""
        for params, msg in (
            (dict(ddnsdomainprimaryport="0"), "A valid primary DDNS port number must be specified."),
            (dict(ddnsdomainprimaryport="65536"), "A valid primary DDNS port number must be specified."),
            (dict(ddnsdomainprimaryport="domain"), "A valid primary DDNS port number must be specified."),
            (dict(ddnsdomainsecondaryport="x"), "A valid secondary DDNS port number must be specified."),
            (dict(ddnsdomainsecondary="ns2.example.org"), "A valid secondary domain name server IP address must be specified for the dynamic domain name."),
        ):
            with self.subTest(params=params):
                self.load_fixtures()
                with set_module_args(dict(LAN, **params)):
                    self.assertEqual(self.failed()["msg"], msg)

    def test_ddns_fields_stored_empty_are_kept(self):
        """pfSense reads an empty or missing ddnsclientupdates as allow and ddnsdomainkeyalgorithm as hmac-md5, and the
        web GUI saves them empty with Kea: these values keep the stored fields (#273)"""
        implied = dict(ddnsclientupdates="allow", ddnsdomainkeyalgorithm="hmac-md5")

        def store(root, value):
            server = root.find("dhcpd/lan")
            for name in implied:
                if value is None:
                    server.remove(server.find(name))
                else:
                    server.find(name).text = value

        for stored in ("", None):
            with self.subTest(stored=stored):
                self.load_fixtures_with(lambda root, stored=stored: store(root, stored))
                self.assertEqual(self.run_module(LAN, False)["commands"], [])
                self.assertEqual(self.run_module(dict(LAN, **implied), False)["commands"], [])
                result = self.run_module(dict(LAN, domain="example.org"), True)
                self.assertEqual(result["commands"], ["update dhcp_server 'lan' set , domain='example.org'"])
                for name in implied:
                    self.assertEqual(self.server().findtext(name), stored)

        # Other values are written over an empty field, and allow and hmac-md5 over other values
        self.load_fixtures_with(lambda root: store(root, ""))
        result = self.run_module(dict(LAN, ddnsclientupdates="deny", ddnsdomainkeyalgorithm="hmac-sha256"), True)
        self.assertEqual(result["commands"], ["update dhcp_server 'lan' set , ddnsdomainkeyalgorithm='hmac-sha256', ddnsclientupdates='deny'"])
        result = self.run_module(LAN, True)
        self.assertEqual(result["commands"], ["update dhcp_server 'lan' set , ddnsdomainkeyalgorithm='hmac-md5', ddnsclientupdates='allow'"])
        self.assertEqual((self.server().findtext("ddnsclientupdates"), self.server().findtext("ddnsdomainkeyalgorithm")), ("allow", "hmac-md5"))

        # A new server still gets both fields
        self.run_module(dict(interface="opt2", range_from="172.16.0.100", range_to="172.16.0.199"), True)
        self.assertEqual((self.server("opt2").findtext("ddnsclientupdates"), self.server("opt2").findtext("ddnsdomainkeyalgorithm")), ("allow", "hmac-md5"))

    def test_dhcpleaseinlocaltime(self):
        """dhcpleaseinlocaltime is set on every DHCP server, or removed from all of them"""

        def edit(root):
            dhcpd = root.find("dhcpd")
            ET.SubElement(dhcpd.find("lan"), "dhcpinlocaltime").text = "yes"
            ET.SubElement(dhcpd, "opt3")
            ET.SubElement(ET.SubElement(ET.SubElement(dhcpd, "dhcpddata"), "xmldatafile"), "filename").text = "dhcp4.leases"

        self.load_fixtures_with(edit)
        result = self.run_module(dict(LAN, dhcpleaseinlocaltime=True), True)
        commands = ["update dhcp_server 'lan' set , dhcpleaseinlocaltime={0}", "update dhcp_server 'opt1' set dhcpleaseinlocaltime={0}"]
        self.assertEqual(result["commands"], [command.format(True) for command in commands])
        tree = ET.parse(self.tmp_file)
        stored = [tree.findtext("dhcpd/{0}/dhcpleaseinlocaltime".format(server)) for server in ("lan", "opt1", "opt3", "dhcpddata")]
        self.assertEqual(stored, ["yes", "yes", None, None])
        self.assertIsNone(tree.find("dhcpd/lan/dhcpinlocaltime"))
        self.assertEqual(self.run_module(dict(LAN, dhcpleaseinlocaltime=True), False)["commands"], [])
        self.assertEqual(self.run_module(LAN, False)["commands"], [])

        result = self.run_module(dict(LAN, dhcpinlocaltime=False), True)
        self.assertEqual(result["commands"], [command.format(False) for command in commands])
        self.assertEqual(ET.parse(self.tmp_file).findall("dhcpd/*/dhcpleaseinlocaltime"), [])

    def test_dhcpleaseinlocaltime_other_servers_only(self):
        """the setting changes on another server only"""
        self.load_fixtures_with(lambda root: self.set_fields(root.find("dhcpd/lan"), dhcpleaseinlocaltime="yes"))
        result = self.run_module(dict(LAN, dhcpleaseinlocaltime=True), True)
        self.assertEqual(result["commands"], ["update dhcp_server 'opt1' set dhcpleaseinlocaltime=True"])
        self.assertEqual(self.server("opt1").findtext("dhcpleaseinlocaltime"), "yes")

    def load_kea_fixtures(self, backend="kea", dnsreg=False, earlydnsreg=False, mapping_policy=None):
        """the Kea backend, with a static mapping on the LAN"""

        def edit(root):
            if backend:
                ET.SubElement(root, "dhcpbackend").text = backend
            kea = ET.SubElement(root, "kea")
            if dnsreg:
                ET.SubElement(kea, "dnsreg")
            if earlydnsreg:
                ET.SubElement(kea, "earlydnsreg")
            mapping = ET.SubElement(root.find("dhcpd/lan"), "staticmap")
            self.set_fields(mapping, mac="02:00:00:00:00:01", ipaddr="192.168.1.10", hostname="printer")
            if mapping_policy is not None:
                self.set_fields(mapping, earlydnsregpolicy=mapping_policy)

        self.load_fixtures_with(edit)

    def assert_applied(self, dns):
        command = self.php_command()
        self.assertIn("services_dhcpd_configure();", command)
        self.assertEqual("services_unbound_configure()" in command, dns, command)
        if dns:
            self.assertEqual(command, DHCP_DNS_APPLY_PHP)

    def test_dns_apply(self):
        """with Kea, the DNS Resolver is reconfigured when its registrations change"""
        for kwargs, params, dns in (
            (dict(), dict(dnsregpolicy="enable"), True),
            (dict(dnsreg=True), dict(dnsregpolicy="enable"), False),
            (dict(dnsreg=True), dict(dnsregpolicy="disable"), True),
            (dict(), dict(earlydnsregpolicy="enable"), True),
            (dict(earlydnsreg=True), dict(earlydnsregpolicy="enable"), False),
            (dict(earlydnsreg=True), dict(domain="lan.example.org"), True),
            (dict(earlydnsreg=True, mapping_policy="disable"), dict(domain="lan.example.org"), False),
            (dict(earlydnsreg=True), dict(defaultleasetime=3600), False),
            (dict(backend=None), dict(dnsregpolicy="enable", earlydnsregpolicy="enable"), False),
            (dict(backend="isc"), dict(dnsregpolicy="enable", earlydnsregpolicy="enable"), False),
        ):
            with self.subTest(fixture=kwargs, params=params):
                self.load_kea_fixtures(**kwargs)
                self.run_module(dict(LAN, **params), True)
                self.assert_applied(dns)

    def test_dns_apply_on_delete(self):
        """deleting a server whose static mapping is registered early reconfigures the DNS Resolver"""
        for earlydnsreg in (True, False):
            with self.subTest(earlydnsreg=earlydnsreg):
                self.load_kea_fixtures(earlydnsreg=earlydnsreg)
                self.run_module(dict(interface="lan", state="absent"), True)
                self.assert_applied(earlydnsreg)

    def test_kea_check_mode(self):
        """check mode reports the change and writes nothing"""
        self.load_kea_fixtures()
        with open(self.tmp_file) as config:
            before = config.read()
        result = self.run_module(dict(LAN, dnsregpolicy="enable", custom_kea_config=KEA_CONFIG, dhcpleaseinlocaltime=True, _ansible_check_mode=True), True)
        self.assertEqual(len(result["commands"]), 2)
        self.phpshell.assert_not_called()
        with open(self.tmp_file) as config:
            self.assertEqual(config.read(), before)
