# Copyright: (c) 2023 Orion Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from base64 import b64decode, b64encode
import json
import xml.etree.ElementTree as ET

from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args
from ansible_collections.pfsensible.core.plugins.modules import pfsense_dhcp_static
from ansible_collections.pfsensible.core.plugins.module_utils.dhcp_common import DHCP_DNS_APPLY_PHP
from ansible_collections.pfsensible.core.plugins.module_utils.dhcp_static import PFSenseDHCPStaticModule
from .pfsense_module import TestPFSenseModule

MAPPING = dict(name="dhcphostid", macaddr="ab:ab:ab:ab:ab:ab", ipaddr="10.0.0.100", hostname="dhcphostname", netif="opt1")
KEA_CONFIG = {"option-data": [{"name": "tftp-server-name", "data": "tftp.example.org"}]}


def b64(text):
    return b64encode(text.encode()).decode()


def numberoptions_of(elt):
    """the custom DHCP options of a mapping element, decoded"""
    return [
        dict(number=int(item.findtext("number")), type=item.findtext("type"), value=b64decode(item.findtext("value") or "").decode())
        for item in elt.findall("numberoptions/item")
    ]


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
        ]:
            self.check_param_equal_or_present(obj, target_elt, option)
        if obj.get("numberoptions"):
            self.assertEqual(numberoptions_of(target_elt), obj["numberoptions"])
        else:
            self.assert_xml_elt_is_none_or_empty(target_elt, "numberoptions")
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

    def mapping(self):
        return ET.parse(self.tmp_file).find("dhcpd/opt1/staticmap[cid='dhcphostid']")

    @staticmethod
    def set_fields(elt, **fields):
        for name, value in fields.items():
            child = elt.find(name)
            if child is None:
                child = ET.SubElement(elt, name)
            child.text = value

    def test_earlydnsregpolicy(self):
        """the early DNS registration policy of a mapping"""
        self.load_fixtures()
        self.assertEqual(self.run_module(dict(MAPPING, earlydnsregpolicy="default"), False)["commands"], [])
        self.assertIsNone(self.mapping().find("earlydnsregpolicy"))

        result = self.run_module(dict(MAPPING, earlydnsregpolicy="enable"), True)
        self.assertEqual(result["commands"], ["update dhcp_static 'dhcphostid' set earlydnsregpolicy='enable'"])
        self.assertEqual(self.mapping().findtext("earlydnsregpolicy"), "enable")
        self.assertEqual(self.run_module(dict(MAPPING, earlydnsregpolicy="enable"), False)["commands"], [])
        self.assertEqual(self.run_module(MAPPING, False)["commands"], [])
        result = self.run_module(dict(MAPPING, earlydnsregpolicy="default"), True)
        self.assertEqual(result["commands"], ["update dhcp_static 'dhcphostid' set earlydnsregpolicy='default'"])

        for stored in ("default", ""):
            self.load_fixtures_with(lambda root, stored=stored: self.set_fields(root.find("dhcpd/opt1/staticmap"), earlydnsregpolicy=stored))
            self.assertEqual(self.run_module(dict(MAPPING, earlydnsregpolicy="default"), False)["commands"], [])

    def test_earlydnsregpolicy_on_create(self):
        """a new mapping gets the policy given, and none when it is not set"""
        params = dict(name="printer", macaddr="ab:ab:ab:ab:ab:ac", ipaddr="10.0.0.101", hostname="printer", netif="opt1")
        self.load_fixtures()
        result = self.run_module(dict(params, earlydnsregpolicy="enable", custom_kea_config=KEA_CONFIG), True)
        self.assertEqual(
            result["commands"],
            [
                "create dhcp_static 'printer', macaddr='ab:ab:ab:ab:ab:ac', ipaddr='10.0.0.101', hostname='printer', earlydnsregpolicy='enable', "
                """custom_kea_config='{"option-data": [{"data": "tftp.example.org", "name": "tftp-server-name"}]}'"""
            ],
        )
        created = ET.parse(self.tmp_file).find("dhcpd/opt1/staticmap[cid='printer']")
        self.assertEqual(created.findtext("earlydnsregpolicy"), "enable")
        self.assertEqual(json.loads(b64decode(created.findtext("custom_kea_config"))), KEA_CONFIG)

        self.load_fixtures()
        self.run_module(params, True)
        created = ET.parse(self.tmp_file).find("dhcpd/opt1/staticmap[cid='printer']")
        self.assertIsNone(created.find("earlydnsregpolicy"))
        self.assertIsNone(created.find("custom_kea_config"))

    def test_custom_kea_config(self):
        """the custom Kea configuration of a mapping is stored base64 encoded, and compared as a JSON object"""
        self.load_fixtures()
        self.assertEqual(self.run_module(dict(MAPPING, custom_kea_config={}), False)["commands"], [])
        result = self.run_module(dict(MAPPING, custom_kea_config=KEA_CONFIG), True)
        self.assertEqual(
            result["commands"],
            ["""update dhcp_static 'dhcphostid' set custom_kea_config='{"option-data": [{"data": "tftp.example.org", "name": "tftp-server-name"}]}'"""],
        )
        self.assertEqual(self.mapping().findtext("custom_kea_config"), b64(json.dumps(KEA_CONFIG, indent=4)))
        self.assertEqual(self.run_module(dict(MAPPING, custom_kea_config=KEA_CONFIG), False)["commands"], [])
        self.assertEqual(self.run_module(MAPPING, False)["commands"], [])

        typed = '{ "option-data" : [ { "data" : "tftp.example.org", "name" : "tftp-server-name" } ] }'
        self.load_fixtures_with(lambda root: self.set_fields(root.find("dhcpd/opt1/staticmap"), custom_kea_config=b64(typed)))
        self.assertEqual(self.run_module(dict(MAPPING, custom_kea_config=KEA_CONFIG), False)["commands"], [])
        result = self.run_module(dict(MAPPING, custom_kea_config={}), True)
        self.assertEqual(result["commands"], ["update dhcp_static 'dhcphostid' set custom_kea_config='{}'"])
        self.assertIsNone(self.mapping().find("custom_kea_config").text)

    def test_numberoptions(self):
        """the custom DHCP options of a mapping"""
        options = [dict(number=66, type="text", value="tftp.example.org"), dict(number=3, type="ip-address", value="10.0.0.1")]
        self.load_fixtures()
        self.run_module(dict(MAPPING, numberoptions=options), True)
        self.assertEqual(numberoptions_of(self.mapping()), options)
        self.assertEqual(self.run_module(dict(MAPPING, numberoptions=options), False)["commands"], [])
        self.run_module(MAPPING, True)
        self.assertEqual(numberoptions_of(self.mapping()), [])
        self.assertIsNotNone(self.mapping().find("numberoptions"))

        with set_module_args(dict(MAPPING, numberoptions=[dict(number=66, type="boolean", value="maybe")])):
            self.assertEqual(self.failed()["msg"], "Boolean type must be true, false, on, or off.")

    def test_ddnsdomainkeyalgorithm_stored_empty_is_kept(self):
        """pfSense reads an empty or missing ddnsdomainkeyalgorithm as hmac-md5, and the web GUI saves it empty with Kea:
        hmac-md5 keeps the stored field (#273)"""

        def store(root, value):
            mapping = root.find("dhcpd/opt1/staticmap[cid='dhcphostid']")
            if value is None:
                mapping.remove(mapping.find("ddnsdomainkeyalgorithm"))
            else:
                mapping.find("ddnsdomainkeyalgorithm").text = value

        for stored in ("", None):
            with self.subTest(stored=stored):
                self.load_fixtures_with(lambda root, stored=stored: store(root, stored))
                self.assertEqual(self.run_module(MAPPING, False)["commands"], [])
                self.assertEqual(self.run_module(dict(MAPPING, ddnsdomainkeyalgorithm="hmac-md5"), False)["commands"], [])
                result = self.run_module(dict(MAPPING, hostname="newhostname"), True)
                self.assertEqual(result["commands"], ["update dhcp_static 'dhcphostid' set hostname='newhostname'"])
                self.assertEqual(self.mapping().findtext("ddnsdomainkeyalgorithm"), stored)

        # Another algorithm is written over an empty field, and hmac-md5 over another algorithm
        self.load_fixtures_with(lambda root: store(root, ""))
        self.run_module(dict(MAPPING, ddnsdomainkeyalgorithm="hmac-sha256"), True)
        self.assertEqual(self.mapping().findtext("ddnsdomainkeyalgorithm"), "hmac-sha256")
        self.run_module(MAPPING, True)
        self.assertEqual(self.mapping().findtext("ddnsdomainkeyalgorithm"), "hmac-md5")

        # A new mapping still gets the field
        self.run_module(dict(name="printer", macaddr="ab:ab:ab:ab:ab:ac", ipaddr="10.0.0.101", netif="opt1"), True)
        created = ET.parse(self.tmp_file).find("dhcpd/opt1/staticmap[cid='printer']")
        self.assertEqual(created.findtext("ddnsdomainkeyalgorithm"), "hmac-md5")

    def load_kea_fixtures(self, backend="kea", earlydnsreg=True, server_policy=None):
        """the Kea backend, with the early DNS registration enabled globally"""

        def edit(root):
            if backend:
                ET.SubElement(root, "dhcpbackend").text = backend
            kea = ET.SubElement(root, "kea")
            if earlydnsreg:
                ET.SubElement(kea, "earlydnsreg")
            if server_policy is not None:
                self.set_fields(root.find("dhcpd/opt1"), earlydnsregpolicy=server_policy)

        self.load_fixtures_with(edit)

    def assert_applied(self, dns):
        command = self.phpshell.call_args[0][0]
        self.assertIn("services_dhcpd_configure();", command)
        self.assertEqual(command == DHCP_DNS_APPLY_PHP, dns, command)

    def test_dns_apply(self):
        """with Kea, the DNS Resolver is reconfigured when the host entry of a mapping changes"""
        new = dict(name="printer", macaddr="ab:ab:ab:ab:ab:ac", ipaddr="10.0.0.101", netif="opt1")
        for kwargs, params, dns in (
            (dict(), dict(MAPPING, hostname="newhostname"), True),
            (dict(), dict(MAPPING, descr="printer"), False),
            (dict(), dict(MAPPING, domain="example.org"), True),
            (dict(), dict(MAPPING, earlydnsregpolicy="disable"), True),
            (dict(), dict(MAPPING, earlydnsregpolicy="enable"), False),
            (dict(), dict(new, hostname="printer"), True),
            (dict(), new, False),
            (dict(earlydnsreg=False), dict(MAPPING, hostname="newhostname"), False),
            (dict(earlydnsreg=False), dict(MAPPING, earlydnsregpolicy="enable"), True),
            (dict(earlydnsreg=False, server_policy="enable"), dict(MAPPING, hostname="newhostname"), True),
            (dict(server_policy="disable"), dict(MAPPING, hostname="newhostname"), False),
            (dict(backend="isc"), dict(MAPPING, hostname="newhostname"), False),
            (dict(backend=None), dict(MAPPING, earlydnsregpolicy="enable"), False),
        ):
            with self.subTest(fixture=kwargs, params=params):
                self.load_kea_fixtures(**kwargs)
                self.run_module(params, True)
                self.assert_applied(dns)

    def test_dns_apply_on_delete(self):
        """deleting a mapping registered early reconfigures the DNS Resolver"""
        for earlydnsreg in (True, False):
            with self.subTest(earlydnsreg=earlydnsreg):
                self.load_kea_fixtures(earlydnsreg=earlydnsreg)
                self.run_module(dict(name="dhcphostid", netif="opt1", state="absent"), True)
                self.assert_applied(earlydnsreg)
