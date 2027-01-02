# Copyright: (c) 2018, Frederic Bor <frederic.bor@wanadoo.fr>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from xml.etree import ElementTree as ET
from base64 import b64encode

from ansible_collections.pfsensible.core.plugins.modules import pfsense_interface
from ansible_collections.pfsensible.core.plugins.module_utils.interface import PFSenseInterfaceModule
from .pfsense_module import TestPFSenseModule, set_module_args


class TestPFSenseInterfaceModule(TestPFSenseModule):
    module = pfsense_interface

    def __init__(self, *args, **kwargs):
        super(TestPFSenseInterfaceModule, self).__init__(*args, **kwargs)
        self.config_file = "pfsense_interface_config.xml"
        self.pfmodule = PFSenseInterfaceModule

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

        super(TestPFSenseInterfaceModule, self).setUp()

        self.php.return_value = None
        self.php.side_effect = php_mock

    def tearDown(self):
        """mocking down"""
        super(TestPFSenseInterfaceModule, self).tearDown()

        self.php.stop()

    ##############
    # tests utils
    #
    def get_target_elt(self, obj, absent=False, module_result=None):
        """get the generated interface xml definition"""
        elt_filter = {}
        elt_filter["descr"] = obj["descr"]

        return self.assert_has_xml_tag("interfaces", elt_filter, absent=absent)

    def check_target_elt(self, obj, target_elt):
        """test the xml definition of interface"""
        if "interface_descr" in obj and obj["interface_descr"] == "uniq":
            obj["interface"] = "vmx0.100"
        self.assert_xml_elt_equal(target_elt, "if", self.unalias_interface(obj["interface"], physical=True))

        # bools
        if obj.get("enable"):
            self.assert_xml_elt_is_none_or_empty(target_elt, "enable")
        else:
            self.assert_not_find_xml_elt(target_elt, "enable")

        if obj.get("blockpriv"):
            self.assert_xml_elt_equal(target_elt, "blockpriv", "")
        else:
            self.assert_not_find_xml_elt(target_elt, "blockpriv")

        if obj.get("blockbogons"):
            self.assert_xml_elt_equal(target_elt, "blockbogons", "")
        else:
            self.assert_not_find_xml_elt(target_elt, "blockbogons")

        # ipv4 type related
        if obj.get("ipv4_type") is None or obj.get("ipv4_type") == "none":
            self.assert_not_find_xml_elt(target_elt, "ipaddr")
            self.assert_not_find_xml_elt(target_elt, "subnet")
            self.assert_not_find_xml_elt(target_elt, "gateway")
        elif obj.get("ipv4_type") == "static":
            if obj.get("ipv4_address"):
                self.assert_xml_elt_equal(target_elt, "ipaddr", obj["ipv4_address"])
            if obj.get("ipv4_prefixlen"):
                self.assert_xml_elt_equal(target_elt, "subnet", str(obj["ipv4_prefixlen"]))
            if obj.get("ipv4_gateway"):
                self.assert_xml_elt_equal(target_elt, "gateway", obj["ipv4_gateway"])

        # ipv6 type related
        if obj.get("ipv6_type") is None or obj.get("ipv6_type") in ["none"]:
            self.assert_not_find_xml_elt(target_elt, "ipaddrv6")
            self.assert_not_find_xml_elt(target_elt, "subnetv6")
            self.assert_not_find_xml_elt(target_elt, "gatewayv6")
        elif obj.get("ipv6_type") == "slaac":
            self.assert_xml_elt_equal(target_elt, "ipaddrv6", "slaac")
            self.assert_not_find_xml_elt(target_elt, "subnetv6")
            self.assert_not_find_xml_elt(target_elt, "gatewayv6")
        elif obj.get("ipv6_type") == "static":
            if obj.get("ipv6_address"):
                self.assert_xml_elt_equal(target_elt, "ipaddrv6", obj["ipv6_address"])
            if obj.get("ipv6_prefixlen"):
                self.assert_xml_elt_equal(target_elt, "subnetv6", str(obj["ipv6_prefixlen"]))
            if obj.get("ipv6_gateway"):
                self.assert_xml_elt_equal(target_elt, "gatewayv6", obj["ipv6_gateway"])

        # mac, mss, mtu
        if obj.get("mac"):
            self.assert_xml_elt_equal(target_elt, "spoofmac", obj["mac"].lower().replace("-", ":"))
        else:
            self.assert_xml_elt_is_none_or_empty(target_elt, "spoofmac")

        if obj.get("mtu"):
            self.assert_xml_elt_equal(target_elt, "mtu", str(obj["mtu"]))
        else:
            self.assert_not_find_xml_elt(target_elt, "mtu")

        if obj.get("mss"):
            self.assert_xml_elt_equal(target_elt, "mss", str(obj["mss"]))
        else:
            self.assert_not_find_xml_elt(target_elt, "mss")

    ##############
    # tests
    #
    def test_pre_update_failure_stops_before_save(self):
        self.load_fixtures()
        self.phpshell.return_value = (7, "private pre-update output", "prepare failed")
        with set_module_args(dict(descr="vt1", state="absent")):
            result = self.failed()
        self.assertFalse(result["changed"])
        self.assertEqual(result["rc"], 7)
        self.assertEqual(result["stderr"], "prepare failed")
        self.assertNotIn("private pre-update output", repr(result))
        self.assertFalse(self.load_xml_result())
        self.phpshell.assert_called_once()

    def test_apply_failure_after_save(self):
        self.load_fixtures()
        self.phpshell.side_effect = [(0, "prepare", "notice"), (42, "private apply output", "")]
        with set_module_args(dict(descr="VOICE", interface="vmx0.100")):
            result = self.failed()
        self.assertTrue(result["changed"])
        self.assertEqual(result["rc"], 42)
        php = self.phpshell.call_args.args[0]
        self.assertLess(php.index("if (services_snmpd_configure() != 0) exit(1);"), php.index("clear_subsystem_dirty('interfaces');"))
        self.assertNotIn("private apply output", repr(result))
        self.assertTrue(self.load_xml_result())
        self.assertIsNotNone(self.get_target_elt(dict(descr="VOICE")))

    def test_warnings_preserve_both_hooks_output(self):
        self.phpshell.side_effect = [(0, "prepare", "notice"), (0, "apply", "warning")]
        with set_module_args(dict(descr="VOICE", interface="vmx0.100")):
            result = self.execute_module(changed=True)
        self.assertEqual(result["stdout"], "prepareapply")
        self.assertEqual(result["stderr"], "noticewarning")

    def test_interface_create_no_address(self):
        """test creation of a new interface with no address"""
        interface = dict(descr="VOICE", interface="vmx0.100")
        command = "create interface 'VOICE', port='vmx0.100'"
        self.do_module_test(interface, command=command)

    def test_interface_create_by_descr(self):
        """test creation of a new interface with interface_descr"""
        interface = dict(descr="VOICE", interface_descr="uniq")
        command = "create interface 'VOICE', port='vmx0.100'"
        self.do_module_test(interface, command=command)

    def test_interface_create_on_configured_vlan_with_no_php_inventory(self):
        def php_response(command):
            if "get_interface_list()" in command:
                return None
            return ["autoselect"]

        self.php.side_effect = php_response
        interface = dict(descr="VOICE", interface="vmx0.100")
        self.do_module_test(interface, command="create interface 'VOICE', port='vmx0.100'")

    def test_interface_create_static(self):
        """test creation of a new interface with a static ip"""
        interface = dict(descr="VOICE", interface="vmx0.100", ipv4_type="static", ipv4_address="10.20.30.40", ipv4_prefixlen=24)
        command = "create interface 'VOICE', port='vmx0.100', ipv4_type='static', ipv4_address='10.20.30.40', ipv4_prefixlen='24'"
        self.do_module_test(interface, command=command)

    def test_interface_convert_wan_to_pppoe(self):
        self.load_fixtures()
        config = ET.parse(self.tmp_file)
        ppps = ET.SubElement(config.getroot(), "ppps")
        other_link = ET.SubElement(ppps, "ppp")
        ET.SubElement(other_link, "ptpid").text = "0"
        ET.SubElement(other_link, "type").text = "pptp"
        ET.SubElement(other_link, "if").text = "pptp0"
        config.write(self.tmp_file, encoding="utf-8")

        password = "dedicated ISP password é"
        encoded = b64encode(password.encode()).decode()
        args = dict(descr="WAN", interface="vmx0", enable=True, ipv4_type="pppoe", pppoe_username="isp@example.test", pppoe_password=password)
        with set_module_args(dict(args, _ansible_check_mode=True)):
            preview = self.changed(True)
        self.assertEqual(preview["ifname"], "wan")
        self.assertNotIn(password, str(preview))
        self.assertNotIn(encoded, str(preview))
        self.assertFalse(self.load_xml_result())
        self.phpshell.assert_not_called()

        with set_module_args(args):
            result = self.changed(True)
        self.assertEqual(preview["diff"], result["diff"])
        config = ET.parse(self.tmp_file)
        self.assertEqual(config.findtext("interfaces/wan/if"), "pppoe1")
        self.assertEqual(config.findtext("interfaces/wan/ipaddr"), "pppoe")
        self.assertIsNone(config.find("interfaces/wan/subnet"))
        link = config.find("ppps/ppp[if='pppoe1']")
        self.assertEqual(
            {child.tag: child.text for child in link},
            dict(ptpid="1", type="pppoe", **{"if": "pppoe1"}, ports="vmx0", username="isp@example.test", password=encoded),
        )
        php = self.phpshell.call_args.args[0]
        self.assertLess(php.index("interface_bring_down('wan', false,"), php.index("interface_configure('wan', true)"))

        self.phpshell.reset_mock()
        with set_module_args(args):
            self.assertEqual(self.changed(False)["commands"], [])
        self.phpshell.assert_not_called()

    def test_interface_rotate_saved_pppoe_password(self):
        self.load_fixtures()
        config = ET.parse(self.tmp_file)
        wan = config.find("interfaces/wan")
        wan.find("if").text = "pppoe3"
        wan.find("ipaddr").text = "pppoe"
        for field in ("subnet", "gateway", "blockbogons", "ipaddrv6", "subnetv6", "gatewayv6"):
            wan.remove(wan.find(field))
        ppps = ET.SubElement(config.getroot(), "ppps")
        link = ET.SubElement(ppps, "ppp")
        saved = {
            "if": "pppoe3",
            "ptpid": "3",
            "type": "pppoe",
            "ports": "vmx0",
            "provider": "isp-service",
            "username": "isp-user",
            "password": "b2xkLXBhc3N3b3Jk",
        }
        for field, value in saved.items():
            ET.SubElement(link, field).text = value
        config.write(self.tmp_file, encoding="utf-8")

        args = dict(descr="wan", interface="pppoe3", enable=True, ipv4_type="pppoe", pppoe_password="new-password")
        with set_module_args(args):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update interface 'wan' set pppoe_settings=updated"])
        saved["password"] = "bmV3LXBhc3N3b3Jk"
        diff = str(result["diff"])
        for secret in ("new-password", saved["password"], "b2xkLXBhc3N3b3Jk"):
            self.assertNotIn(secret, diff)
        self.assertNotEqual(result["diff"]["before"]["pppoe"], result["diff"]["after"]["pppoe"])
        self.assertIn("interface_configure('wan', true)", self.phpshell.call_args.args[0])
        links = ET.parse(self.tmp_file).findall("ppps/ppp")
        self.assertEqual([{child.tag: child.text for child in link} for link in links], [saved])

        self.phpshell.reset_mock()
        del args["pppoe_password"]
        with set_module_args(args):
            self.changed(False)
        self.phpshell.assert_not_called()

    def test_interface_pppoe_requires_credentials_for_new_link(self):
        self.do_module_test(
            dict(descr="WAN2", interface="vmx0.100", ipv4_type="pppoe", pppoe_username="isp-user"),
            failed=True,
            msg="Supply a non-empty pppoe_password for the PPPoE link.",
        )

    def test_interface_create_static_ipv6(self):
        """test creation of a new interface with a static ipv6"""
        interface = dict(descr="VOICE", interface="vmx0.100", ipv6_type="static", ipv6_address="3001::2001:22", ipv6_prefixlen=56)
        command = "create interface 'VOICE', port='vmx0.100', ipv6_type='static', ipv6_address='3001::2001:22', ipv6_prefixlen='56'"
        self.do_module_test(interface, command=command)

    def test_interface_create_with_gateways(self):
        interface = dict(
            descr="WAN2",
            interface="vmx0.100",
            enable=True,
            ipv4_type="static",
            ipv4_address="192.0.2.10",
            ipv4_gateway="WAN2_GW",
            ipv4_gateway_address="192.0.2.1",
            ipv6_type="static",
            ipv6_address="2001:db8::10",
            ipv6_prefixlen=64,
            ipv6_gateway="WAN2_GW6",
            ipv6_gateway_address="fe80::1",
        )
        self.load_fixtures()

        with set_module_args(dict(interface, _ansible_check_mode=True)):
            check_result = self.changed(True)
        self.assertFalse(self.load_xml_result())
        self.phpshell.assert_not_called()

        with set_module_args(interface):
            result = self.changed(True)
        self.assertEqual(result["commands"], check_result["commands"])
        self.assertTrue(self.load_xml_result())
        ifname = result["ifname"]
        self.check_target_elt(interface, self.xml_result.find("interfaces/" + ifname))
        self.assert_xml_elt_dict("gateways", {"name": "WAN2_GW"}, {"interface": ifname, "ipprotocol": "inet", "gateway": "192.0.2.1"})
        self.assert_xml_elt_dict("gateways", {"name": "WAN2_GW6"}, {"interface": ifname, "ipprotocol": "inet6", "gateway": "fe80::1"})
        php = self.phpshell.call_args[0][0]
        self.assertLess(php.index("interface_configure("), php.index("system_routing_configure()"))

        self.phpshell.reset_mock()
        with set_module_args(interface):
            self.assertEqual(self.changed(False)["commands"], [])
        self.phpshell.assert_not_called()

    def test_interface_update_gateway_address(self):
        self.load_fixtures()
        config = ET.parse(self.tmp_file)
        gateway = config.find("gateways/gateway_item[name='GW_WAN']")
        ET.SubElement(gateway, "monitor").text = "192.168.240.254"
        config.write(self.tmp_file, encoding="utf-8")
        interface = dict(
            descr="WAN",
            interface="vmx0",
            enable=True,
            ipv4_type="static",
            ipv4_address="192.168.240.137",
            ipv4_gateway="GW_WAN",
            ipv4_gateway_address="192.168.240.1",
        )
        with set_module_args(interface):
            self.changed(True)

        with set_module_args(dict(interface, ipv4_gateway_address="192.168.240.2")):
            self.assertEqual(self.changed(True)["commands"], ["update gateway 'GW_WAN' set gateway='192.168.240.2'"])
        self.assertTrue(self.load_xml_result())
        self.assert_xml_elt_dict("gateways", {"name": "GW_WAN"}, {"gateway": "192.168.240.2", "descr": "Interface wan Gateway", "monitor": "192.168.240.254"})
        self.assertEqual(self.xml_result.findtext("gateways/defaultgw4"), "GW_WAN")

        del interface["ipv4_gateway_address"]
        with set_module_args(interface):
            self.changed(False)

    def test_interface_invalid_gateway_leaves_configuration_unchanged(self):
        interface = dict(
            descr="WAN2",
            interface="vmx0.100",
            ipv4_type="static",
            ipv4_address="192.0.2.10",
            ipv4_gateway="WAN2_GW",
            ipv4_gateway_address="192.0.2.1",
            ipv6_type="static",
            ipv6_address="2001:db8::10",
            ipv6_prefixlen=64,
            ipv6_gateway="WAN2_GW6",
            ipv6_gateway_address="2001:db8:1::1",
        )
        self.do_module_test(interface, failed=True, msg="The gateway address 2001:db8:1::1 does not lie within one of the chosen interface's subnets.")
        self.assertIsNone(ET.parse(self.tmp_file).find("gateways/gateway_item[name='WAN2_GW']"))
        self.phpshell.assert_not_called()

    def test_interface_gateway_name_owned_by_another_interface(self):
        interface = dict(
            descr="WAN2", interface="vmx0.100", ipv4_type="static", ipv4_address="192.0.2.10", ipv4_gateway="GW_LAN", ipv4_gateway_address="192.0.2.1"
        )
        self.do_module_test(interface, failed=True, msg="Gateway GW_LAN already belongs to another interface or address family.")

    def test_new_interface_gateway_requires_existing_name_or_address(self):
        interface = dict(descr="WAN2", interface="vmx0.100", ipv4_type="static", ipv4_address="192.0.2.10", ipv4_gateway="WAN2_GW")
        self.do_module_test(interface, failed=True, msg="Gateway WAN2_GW does not exist on WAN2")

    def test_interface_create_slaac(self):
        """test creation of a new interface with slaac"""
        interface = dict(descr="VOICE", interface="vmx0.100", ipv6_type="slaac")
        command = "create interface 'VOICE', port='vmx0.100', ipv6_type='slaac'"
        self.do_module_test(interface, command=command)

    def test_interface_dhcp6_updates_existing_settings(self):
        self.load_fixtures()
        args = dict(
            descr="VOICE",
            interface="vmx0.100",
            enable=True,
            ipv4_type="dhcp",
            ipv6_type="dhcp6",
            dhcp6_prefix_delegation_size="64",
            dhcp6_prefix_only=True,
            dhcp6_send_prefix_hint=True,
            dhcp6_use_ipv4=True,
            dhcp6_without_ra=True,
            dhcp6_vlan_priority="bk",
        )
        with set_module_args(args):
            result = self.changed(True)
        self.assertIn("dhcp6_prefix_delegation_size='64'", result["commands"][0])
        self.assertTrue(self.load_xml_result())
        path = "interfaces/" + result["ifname"]
        interface = self.xml_result.find(path)
        self.assertEqual(interface.findtext("ipaddrv6"), "dhcp6")
        self.assertEqual(interface.findtext("dhcp6-ia-pd-len"), "0")
        self.assertEqual(interface.findtext("dhcp6cvpt"), "bk")
        for field in ("dhcp6prefixonly", "dhcp6-ia-pd-send-hint", "dhcp6usev4iface", "dhcp6withoutra", "dhcp6vlanenable"):
            self.assertIsNotNone(interface.find(field))

        args = dict(descr="VOICE", interface="vmx0.100", enable=True, ipv4_type="dhcp", ipv6_type="dhcp6")
        with set_module_args(args):
            self.changed(False)
        args.update(dhcp6_prefix_delegation_size="none", dhcp6_prefix_only=False, dhcp6_vlan_priority="none")
        with set_module_args(args):
            self.changed(True)
        interface = ET.parse(self.tmp_file).find(path)
        self.assertEqual(interface.findtext("dhcp6-ia-pd-len"), "none")
        for field in ("dhcp6-ia-pd-send-hint", "dhcp6prefixonly", "dhcp6vlanenable", "dhcp6cvpt"):
            self.assertIsNone(interface.find(field))
        self.assertIsNotNone(interface.find("dhcp6withoutra"))

    def test_interface_switches_6rd_to_6to4(self):
        self.load_fixtures()
        args = dict(descr="VOICE", interface="vmx0.100", enable=True, ipv4_type="dhcp")
        tunnel = dict(args, ipv6_type="6rd", ipv6_6rd_prefix="2001:db8::/32", ipv6_6rd_border_relay="192.0.2.1", ipv6_6rd_ipv4_prefixlen=8)
        with set_module_args(tunnel):
            result = self.changed(True)
        path = "interfaces/" + result["ifname"]
        self.assertTrue(self.load_xml_result())
        interface = self.xml_result.find(path)
        for field, value in (("ipaddrv6", "6rd"), ("prefix-6rd", "2001:db8::/32"), ("gateway-6rd", "192.0.2.1"), ("prefix-6rd-v4plen", "8")):
            self.assertEqual(interface.findtext(field), value)
        with set_module_args(tunnel):
            self.changed(False)

        with set_module_args(dict(args, ipv6_type="6to4")):
            self.changed(True)
        interface = ET.parse(self.tmp_file).find(path)
        self.assertEqual(interface.findtext("ipaddrv6"), "6to4")
        for field in ("prefix-6rd", "gateway-6rd", "prefix-6rd-v4plen"):
            self.assertIsNone(interface.find(field))
        php = self.phpshell.call_args.args[0]
        self.assertLess(php.index("interface_bring_down('{0}', false,".format(result["ifname"])), php.index("interface_configure("))
        with set_module_args(dict(args, ipv6_type="6to4")):
            self.changed(False)

    def test_interface_rejects_invalid_ipv6_mode_options(self):
        args = dict(descr="VOICE", interface="vmx0.100")
        cases = (
            (dict(ipv6_type="dhcp6", dhcp6_send_prefix_hint=True), "dhcp6_send_prefix_hint requires a DHCP6 prefix delegation size."),
            (dict(ipv6_type="6to4", ipv6_prefix_id=0), "ipv6_prefix_id requires ipv6_type=track_interface."),
            (
                dict(ipv6_type="6rd", ipv6_6rd_prefix="2001:db8::/40", ipv6_6rd_border_relay="192.0.2.1"),
                "The 6rd prefix and embedded IPv4 bits must fit in 64 bits.",
            ),
            (dict(ipv6_type="track_interface", ipv6_interface="INVALID"), "ipv6_interface must refer to another assigned interface."),
        )
        for options, message in cases:
            with self.subTest(options=options):
                self.do_module_test(dict(args, **options), failed=True, msg=message)

    def test_interface_create_none_mac_mtu_mss(self):
        """test creation of a new interface"""
        interface = dict(descr="VOICE", interface="vmx0.100", mac="00:11:22:33:44:55", mtu=1500, mss=1100)
        command = "create interface 'VOICE', port='vmx0.100', mac='00:11:22:33:44:55', mtu='1500', mss='1100'"
        self.do_module_test(interface, command=command)

    def test_interface_create_mss_without_mtu(self):
        """test creation of a new interface with mss and without mtu"""
        interface = dict(descr="VOICE", interface="vmx0.100", mss=1400)
        command = "create interface 'VOICE', port='vmx0.100', mss='1400'"
        self.do_module_test(interface, command=command)

    def test_interface_create_mtu_mss_min(self):
        """test creation of a new interface with the smallest mtu and mss"""
        interface = dict(descr="VOICE", interface="vmx0.100", mtu=576, mss=576)
        command = "create interface 'VOICE', port='vmx0.100', mtu='576', mss='576'"
        self.do_module_test(interface, command=command)

    def test_interface_create_mtu_mss_max(self):
        """test creation of a new interface with the largest mtu and mss"""
        interface = dict(descr="VOICE", interface="vmx0.100", mtu=9000, mss=65535)
        command = "create interface 'VOICE', port='vmx0.100', mtu='9000', mss='65535'"
        self.do_module_test(interface, command=command)

    def test_interface_error_mss(self):
        """test error invalid mss"""
        interface = dict(descr="VOICE", interface="vmx0.100", mtu=1500, mss=0)
        msg = "mss must be between 576 and 65535."
        self.do_module_test(interface, failed=True, msg=msg)

    def test_interface_error_mss_low(self):
        """test error mss below the range of the web GUI"""
        interface = dict(descr="VOICE", interface="vmx0.100", mss=575)
        msg = "mss must be between 576 and 65535."
        self.do_module_test(interface, failed=True, msg=msg)

    def test_interface_error_mss_high(self):
        """test error mss above the range of the web GUI"""
        interface = dict(descr="VOICE", interface="vmx0.100", mss=65536)
        msg = "mss must be between 576 and 65535."
        self.do_module_test(interface, failed=True, msg=msg)

    def test_interface_error_mtu_low(self):
        """test error mtu below the range of the web GUI"""
        interface = dict(descr="VOICE", interface="vmx0.100", mtu=575)
        msg = "mtu must be between 576 and 9000."
        self.do_module_test(interface, failed=True, msg=msg)

    def test_interface_error_mtu_high(self):
        """test error mtu above the range of the web GUI"""
        interface = dict(descr="VOICE", interface="vmx0.100", mtu=9001)
        msg = "mtu must be between 576 and 9000."
        self.do_module_test(interface, failed=True, msg=msg)

    def test_interface_error_mtu_gif(self):
        """test error mtu below the range of the web GUI for a GIF tunnel"""
        php_mock = self.php.side_effect

        def gif_php_mock(command):
            result = php_mock(command)
            if "get_interface_list" in command:
                result["gif0"] = dict()
            return result

        self.php.side_effect = gif_php_mock
        interface = dict(descr="TUNNEL", interface="gif0", mtu=1279)
        msg = "mtu must be between 1280 and 8192."
        self.do_module_test(interface, failed=True, msg=msg)

    def test_interface_error_mtu_gif_descr(self):
        """test error mtu below the range of the web GUI for a GIF tunnel given by its description"""
        php_mock = self.php.side_effect

        def gif_php_mock(command):
            result = php_mock(command)
            if "get_interface_list" in command:
                result["gif0"] = dict(descr="tunnel")
            return result

        self.php.side_effect = gif_php_mock
        interface = dict(descr="TUNNEL", interface_descr="tunnel", mtu=1279)
        msg = "mtu must be between 1280 and 8192."
        self.do_module_test(interface, failed=True, msg=msg)

    def test_interface_delete(self):
        """test deletion of an interface"""
        interface = dict(descr="vt1")
        command = "delete interface 'vt1'"
        self.do_module_test(interface, delete=True, command=command)

    def test_interface_delete_lan(self):
        """test deletion of an interface"""
        interface = dict(descr="lan")
        commands = [
            "delete rule_separator 'test_separator', interface='lan'",
            "update rule 'floating_rule_2' on 'floating(lan,wan,lan_1100)' set interface='wan,lan_1100'",
            "delete rule 'floating_rule_1' on 'floating(lan)'",
            "delete rule 'antilock_out_1' on 'lan'",
            "delete rule 'antilock_out_2' on 'lan'",
            "delete rule 'antilock_out_3' on 'lan'",
            "delete interface 'lan'",
        ]
        self.do_module_test(interface, delete=True, command=commands)

    def test_interface_delete_fails(self):
        """test deletion of an interface that is part of a group"""
        interface = dict(descr="lan_1100")
        msg = "The interface is part of the group IFGROUP1. Please remove it from the group first."
        self.do_module_test(interface, delete=True, failed=True, msg=msg)

    def test_interface_update_noop(self):
        """test not updating a interface"""
        interface = dict(descr="lan_1100", interface="vmx1.1100", enable=True, ipv4_type="static", ipv4_address="172.16.151.210", ipv4_prefixlen=24)
        self.do_module_test(interface, changed=False)

    def test_interface_update_name(self):
        """test updating interface name"""
        interface = dict(descr="wlan_1100", interface="vmx1.1100", enable=True, ipv4_type="static", ipv4_address="172.16.151.210", ipv4_prefixlen=24)
        command = "update interface 'lan_1100' set interface='wlan_1100'"
        self.do_module_test(interface, changed=True, command=command)

    def test_interface_update_enable(self):
        """test disabling interface"""
        interface = dict(descr="lan_1100", interface="vmx1.1100", enable=False, ipv4_type="static", ipv4_address="172.16.151.210", ipv4_prefixlen=24)
        command = "update interface 'lan_1100' set enable=False"
        self.do_module_test(interface, changed=True, command=command)

    def test_interface_update_enable2(self):
        """test enabling interface"""
        interface = dict(descr="vt1", interface="vmx3", enable=True)
        command = "update interface 'vt1' set enable=True"
        self.do_module_test(interface, changed=True, command=command)

    def test_interface_update_mac(self):
        """test updating mac"""
        interface = dict(
            descr="lan_1100",
            interface="vmx1.1100",
            enable=True,
            ipv4_type="static",
            ipv4_address="172.16.151.210",
            ipv4_prefixlen=24,
            mac="00:11:22:33:44:55",
        )
        command = "update interface 'lan_1100' set mac='00:11:22:33:44:55'"
        self.do_module_test(interface, changed=True, command=command)

    def test_interface_update_mac_upper_case_dashes(self):
        """test updating mac with an upper case address with dashes, stored in lower case with colons"""
        interface = dict(
            descr="lan_1100",
            interface="vmx1.1100",
            enable=True,
            ipv4_type="static",
            ipv4_address="172.16.151.210",
            ipv4_prefixlen=24,
            mac="00-11-22-AA-BB-CC",
        )
        command = "update interface 'lan_1100' set mac='00:11:22:aa:bb:cc'"
        self.do_module_test(interface, changed=True, command=command)

    def test_interface_create_mac_lower_case(self):
        """test creation of a new interface with a lower case mac"""
        interface = dict(descr="VOICE", interface="vmx0.100", mac="00:11:22:aa:bb:cc")
        command = "create interface 'VOICE', port='vmx0.100', mac='00:11:22:aa:bb:cc'"
        self.do_module_test(interface, command=command)

    def test_interface_create_mac_upper_case_dashes(self):
        """test creation of a new interface with an upper case mac with dashes, logged as it is stored"""
        interface = dict(descr="VOICE", interface="vmx0.100", mac="00-11-22-AA-BB-CC")
        command = "create interface 'VOICE', port='vmx0.100', mac='00:11:22:aa:bb:cc'"
        self.do_module_test(interface, command=command)

    def test_interface_error_mac(self):
        """test error invalid mac"""
        interface = dict(descr="VOICE", interface="vmx0.100", mac="00:11:22:aa:bb:cg")
        msg = "MAC address must be in the following format: xx:xx:xx:xx:xx:xx (or blank)."
        self.do_module_test(interface, failed=True, msg=msg)

    def test_interface_update_blocks(self):
        """test updating block fields"""
        interface = dict(
            descr="lan_1100",
            interface="vmx1.1100",
            enable=True,
            ipv4_type="static",
            ipv4_address="172.16.151.210",
            ipv4_prefixlen=24,
            blockpriv=True,
            blockbogons=True,
        )
        command = "update interface 'lan_1100' set blockpriv=True, blockbogons=True"
        self.do_module_test(interface, changed=True, command=command)

    def test_interface_error_used(self):
        """test error already used"""
        interface = dict(descr="lan_1100", interface="vmx1", enable=True, ipv4_type="static", ipv4_address="172.16.151.210", ipv4_prefixlen=24)
        msg = "Port vmx1 is already in use on interface lan"
        self.do_module_test(interface, failed=True, msg=msg)

    def test_interface_error_gw(self):
        """test error no such gateway"""
        interface = dict(
            descr="lan_1100", interface="vmx1.1100", enable=True, ipv4_type="static", ipv4_address="172.16.151.210", ipv4_prefixlen=24, ipv4_gateway="voice_gw"
        )
        msg = "Gateway voice_gw does not exist on lan_1100"
        self.do_module_test(interface, failed=True, msg=msg)

    def test_interface_error_if(self):
        """test error no such interface"""
        interface = dict(
            descr="wlan_1100", interface="vmx1.1200", enable=True, ipv4_type="static", ipv4_address="172.16.151.210", ipv4_prefixlen=24, ipv4_gateway="voice_gw"
        )
        msg = (
            "vmx1.1200 can't be assigned. Interface may only be one the following: "
            "['vmx0', 'vmx1', 'vmx2', 'vmx3', 'vmx0.100', 'vmx1.1100', 'vmx1.100', 'vmx2.1100']"
        )
        self.do_module_test(interface, failed=True, msg=msg)

    def test_interface_error_eq(self):
        """test error same ipv4 address"""
        interface = dict(descr="VOICE", interface="vmx0.100", ipv4_type="static", ipv4_address="192.168.1.242", ipv4_prefixlen=32)
        msg = "IP address 192.168.1.242/32 is being used by or overlaps with: lan (192.168.1.242/24)"
        self.do_module_test(interface, failed=True, msg=msg)

    def test_interface_error_overlaps1(self):
        """test error same ipv4 address"""
        interface = dict(descr="VOICE", interface="vmx0.100", ipv4_type="static", ipv4_address="192.168.1.1", ipv4_prefixlen=30)
        msg = "IP address 192.168.1.1/30 is being used by or overlaps with: lan (192.168.1.242/24)"
        self.do_module_test(interface, failed=True, msg=msg)

    def test_interface_error_overlaps2(self):
        """test error same ipv4 address"""
        interface = dict(descr="VOICE", interface="vmx0.100", ipv4_type="static", ipv4_address="192.168.1.1", ipv4_prefixlen=22)
        msg = "IP address 192.168.1.1/22 is being used by or overlaps with: lan (192.168.1.242/24)"
        self.do_module_test(interface, failed=True, msg=msg)

    def test_interface_error_inet6_eq(self):
        """test error same ipv6 address"""
        interface = dict(descr="VOICE", interface="vmx0.100", ipv6_type="static", ipv6_address="2001::2001:22", ipv6_prefixlen=127)
        msg = "IP address 2001::2001:22/127 is being used by or overlaps with: lan (2001::2001:22/64)"
        self.do_module_test(interface, failed=True, msg=msg)

    def test_interface_error_inet6_overlaps1(self):
        """test error same ipv6 address"""
        interface = dict(descr="VOICE", interface="vmx0.100", ipv6_type="static", ipv6_address="2001::2001:1", ipv6_prefixlen=64)
        msg = "IP address 2001::2001:1/64 is being used by or overlaps with: lan (2001::2001:22/64)"
        self.do_module_test(interface, failed=True, msg=msg)

    def test_interface_error_inet6_overlaps2(self):
        """test error same ipv6 address"""
        interface = dict(descr="VOICE", interface="vmx0.100", ipv6_type="static", ipv6_address="2001::2001", ipv6_prefixlen=56)
        msg = "IP address 2001::2001/56 is being used by or overlaps with: lan (2001::2001:22/64)"
        self.do_module_test(interface, failed=True, msg=msg)

    def test_interface_delete_sub(self):
        """test delete sub interface"""
        interface = dict(descr="lan_1200", interface="vmx1.1200")
        command = "delete interface 'lan_1200'"
        self.do_module_test(interface, delete=True, command=command)

    def test_interface_error_not_uniq(self):
        """test creation of a new interface with interface_descr"""
        interface = dict(descr="VOICE", interface_descr="notuniq")
        msg = 'Multiple interfaces found for "notuniq"'
        self.do_module_test(interface, failed=True, msg=msg)
