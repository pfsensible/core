# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import base64
import json
import re
import xml.etree.ElementTree as ET

from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args
from ansible_collections.pfsensible.core.plugins.modules import pfsense_virtual_ip_alias, pfsense_virtual_ip_carp, pfsense_virtual_ip_other
from .pfsense_module import TestPFSenseModule


class TestVirtualIP(TestPFSenseModule):
    module = pfsense_virtual_ip_carp

    def setUp(self):
        super(TestVirtualIP, self).setUp()
        self.config_file = "pfsense_nat_port_forward_config.xml"
        self.stacked = False
        self.existing_mode = "carp"
        self.fixture_edits = []

    def load_fixtures(self):
        super(TestVirtualIP, self).load_fixtures()
        tree = ET.parse(self.tmp_file)
        vips = tree.getroot().find("virtualip")
        if vips is None:
            vips = ET.SubElement(tree.getroot(), "virtualip")
        fields = dict(
            mode=self.existing_mode,
            descr="Backup WAN IP",
            subnet="192.0.2.10",
            subnet_bits="24",
            type="single",
            interface="lan",
            vhid="11",
            advskew="0",
            advbase="1",
            password="previous-carp-password",
            uniqid="testcarp",
        )
        vip = ET.SubElement(vips, "vip")
        for key, value in fields.items():
            ET.SubElement(vip, key).text = value
        if self.stacked:
            child = ET.SubElement(vips, "vip")
            for key, value in dict(
                mode="ipalias", type="single", subnet="198.51.100.12", subnet_bits="29", interface="_viptestcarp", uniqid="testalias"
            ).items():
                ET.SubElement(child, key).text = value
        for edit in self.fixture_edits:
            edit(tree.getroot())
        tree.write(self.tmp_file, encoding="utf-8", short_empty_elements=False)

    def applied_change(self, call=None):
        """Return the change the module passed to pfSense to apply, in the given call or in the last one."""
        if call is None:
            call = self.phpshell.call_args
        encoded = re.search(r'base64_decode\("([^"]+)"\)', call[0][0]).group(1)
        return json.loads(base64.b64decode(encoded))[0]

    def assert_carp_password(self, password):
        self.assert_xml_elt_value("virtualip", dict(subnet="192.0.2.10"), "password", password)

    def test_update_without_password_keeps_stored_password(self):
        with set_module_args(dict(address="192.0.2.10/24", interface="lan", vhid=11, descr="LAN gateway")):
            result = self.execute_module(changed=True)
        self.assertEqual(result["diff"]["after"]["descr"], "LAN gateway")
        self.assertNotIn("password", result["diff"]["before"])
        self.assertNotIn("password", result["diff"]["after"])
        self.assertNotIn("previous-carp-password", str(result))
        self.assert_carp_password("previous-carp-password")
        # The module may reload the filter, but it must not bring the VIP down or configure CARP again.
        for call in self.phpshell.call_args_list:
            change = self.applied_change(call)
            self.assertFalse(change["configure"])
            self.assertIsNone(change["remove"])

    def test_unchanged_vip_without_password(self):
        with set_module_args(dict(address="192.0.2.10/24", interface="lan", vhid=11, descr="Backup WAN IP")):
            self.execute_module(changed=False)
        self.assertFalse(self.load_xml_result())
        self.phpshell.assert_not_called()

    def test_update_password_reconfigures(self):
        with set_module_args(dict(address="192.0.2.10/24", interface="lan", vhid=11, descr="Backup WAN IP", password="new-carp-password")):
            result = self.execute_module(changed=True)
        self.assertNotIn("password", result["diff"]["after"])
        self.assertNotIn("new-carp-password", str(result))
        self.assertNotIn("previous-carp-password", str(result))
        self.assert_carp_password("new-carp-password")
        change = self.applied_change()
        self.assertTrue(change["configure"])
        self.assertIsNone(change["remove"])

    def test_same_password_is_unchanged(self):
        with set_module_args(dict(address="192.0.2.10/24", interface="lan", vhid=11, descr="Backup WAN IP", password="previous-carp-password")):
            self.execute_module(changed=False)
        self.phpshell.assert_not_called()

    def test_create_requires_password(self):
        with set_module_args(dict(address="192.0.2.20/24", interface="lan", vhid=20)):
            self.execute_module(failed=True, msg="password is required to create a CARP VIP")
        self.assertFalse(self.load_xml_result())
        self.phpshell.assert_not_called()

        with set_module_args(dict(address="192.0.2.20/24", interface="lan", vhid=20, password="new-carp-password")):
            result = self.execute_module(changed=True)
        self.assertNotIn("password", result["diff"]["after"])
        self.assertNotIn("new-carp-password", str(result))
        self.assert_xml_elt_value("virtualip", dict(subnet="192.0.2.20"), "password", "new-carp-password")
        self.assertTrue(self.applied_change()["configure"])

    def test_reject_empty_password(self):
        for address in ("192.0.2.10/24", "192.0.2.20/24"):
            with self.subTest(address=address), set_module_args(dict(address=address, interface="lan", vhid=11, password="")):
                self.execute_module(failed=True, msg="password must be nonempty")
        self.phpshell.assert_not_called()

    def test_delete_redacts_password_from_diff(self):
        with set_module_args(dict(address="192.0.2.10", state="absent")):
            result = self.execute_module(changed=True)
        self.assertEqual(result["diff"]["before"]["uniqid"], "testcarp")
        self.assertNotIn("password", result["diff"]["before"])
        self.assertNotIn("previous-carp-password", str(result))

    def test_reject_deleting_carp_with_stacked_alias(self):
        self.stacked = True
        with set_module_args(dict(address="192.0.2.10", state="absent")):
            self.execute_module(failed=True, msg="Move or remove the IP Aliases stacked on this CARP VIP first")
        self.phpshell.assert_not_called()

    def test_delete_does_not_target_another_mode(self):
        self.existing_mode = "ipalias"
        with set_module_args(dict(address="192.0.2.10", state="absent")):
            self.execute_module(changed=False)
        self.phpshell.assert_not_called()

    def test_stack_alias_from_different_subnet_by_carp_description(self):
        self.module = pfsense_virtual_ip_alias
        with set_module_args(dict(address="198.51.100.12/29", interface="Backup WAN IP")):
            result = self.execute_module(changed=True)
        self.assertEqual(result["diff"]["after"]["interface"], "_viptestcarp")
        self.assertEqual(result["diff"]["after"]["subnet_bits"], "29")

        self.stacked = True
        for interface in ("Backup WAN IP", "192.0.2.10", "_viptestcarp"):
            with self.subTest(interface=interface), set_module_args(dict(address="198.51.100.12/29", interface=interface)):
                self.execute_module(changed=False)

    def test_stack_alias_rejects_different_ip_address_family(self):
        self.module = pfsense_virtual_ip_alias
        with set_module_args(dict(address="2001:db8::11/64", interface="Backup WAN IP")):
            self.execute_module(failed=True, msg="A stacked IP Alias must use the same IP address family as its CARP VIP")

    def test_stack_alias_by_description_requires_carp(self):
        self.module = pfsense_virtual_ip_alias
        self.existing_mode = "ipalias"
        with set_module_args(dict(address="192.0.2.11/24", interface="Backup WAN IP")):
            self.execute_module(failed=True, msg="Backup WAN IP is not a valid interface")

    def apply_request(self):
        """Return the PHP code the module ran to apply the VIP, and the change it passed."""
        command = self.phpshell.call_args[0][0]
        encoded = re.search(r'base64_decode\("([^"]+)"\)', command).group(1)
        return command, json.loads(base64.b64decode(encoded))[0]

    def test_carp_change_enables_carp_without_resetting_pfsync(self):
        with set_module_args(dict(address="192.0.2.10/24", interface="lan", vhid=12, password="previous-carp-password", descr="Backup WAN IP")):
            self.execute_module(changed=True)
        command, change = self.apply_request()
        self.assertIn("interface_carp_configure($vip, false, $ipalias_reload);", command)
        self.assertIn("enable_carp();", command)
        self.assertNotIn("interfaces_sync_setup", command)
        self.assertEqual(change["remove"], dict(mode="carp", interface="lan", subnet="192.0.2.10", vhid="11"))
        self.assertTrue(change["configure"])

    def test_apply_output_on_stderr_does_not_fail(self):
        stdout = "mwexec(): /sbin/ifconfig vmx1 vhid 12 advskew 0 advbase 1 pass 'previous-carp-password'"
        self.phpshell.return_value = (0, stdout, "PHP Deprecated:  example notice")
        with set_module_args(dict(address="192.0.2.10/24", interface="lan", vhid=12, password="previous-carp-password", descr="Backup WAN IP")):
            result = self.execute_module(changed=True)
        self.assertEqual(result["stderr"], "PHP Deprecated:  example notice")
        self.assertNotIn("previous-carp-password", str(result))

    def test_apply_failure_reports_stderr(self):
        self.phpshell.return_value = (1, "", "PHP Fatal error:  example error")
        with set_module_args(dict(address="192.0.2.10/24", interface="lan", vhid=12, password="previous-carp-password", descr="Backup WAN IP")):
            result = self.execute_module(failed=True, msg="VIP configuration was saved, but pfSense could not apply it")
        self.assertTrue(result["changed"])
        self.assertEqual(result["rc"], 1)
        self.assertEqual(result["stderr"], "PHP Fatal error:  example error")

    def test_description_change_is_not_applied(self):
        args = dict(address="192.0.2.10/24", interface="lan", descr="LAN gateway")
        with set_module_args(dict(args, vhid=11, password="previous-carp-password")):
            result = self.execute_module(changed=True)
        self.assertEqual(result["diff"]["after"]["descr"], "LAN gateway")
        self.assert_xml_elt_value("virtualip", dict(subnet="192.0.2.10"), "descr", "LAN gateway")
        self.phpshell.assert_not_called()

        self.module = pfsense_virtual_ip_alias
        self.existing_mode = "ipalias"
        with set_module_args(args):
            result = self.execute_module(changed=True)
        self.assertEqual(result["diff"]["after"]["descr"], "LAN gateway")
        self.phpshell.assert_not_called()

    def test_reject_network_and_broadcast_addresses(self):
        for module, args in ((pfsense_virtual_ip_carp, dict(vhid=20, password="new-carp-password")), (pfsense_virtual_ip_alias, dict())):
            self.module = module
            for address, msg in (
                ("198.51.100.0/24", "The network address cannot be used for this VIP"),
                ("198.51.100.255/24", "The broadcast address cannot be used for this VIP"),
            ):
                with self.subTest(module=module.__name__, address=address), set_module_args(dict(args, address=address, interface="lan")):
                    self.execute_module(failed=True, msg=msg)
        self.phpshell.assert_not_called()

        # As in the web GUI, the check skips /31 subnets and IPv6.
        for address in ("198.51.100.0/31", "198.51.100.1/31", "2001:db8::/64"):
            with self.subTest(address=address), set_module_args(dict(address=address, interface="lan")):
                self.execute_module(changed=True)

    def test_reject_address_used_by_an_interface_or_pppoe_server(self):
        def add_addresses(root):
            root.find("interfaces/lan/ipaddrv6").text = "2001:DB8:0:1::1"
            pppoe = ET.SubElement(ET.SubElement(root, "pppoes"), "pppoe")
            for key, value in dict(mode="server", pppoeid="0", localip="198.51.100.1").items():
                ET.SubElement(pppoe, key).text = value

        self.fixture_edits.append(add_addresses)
        interface_msg = "address is already assigned as a primary interface address"
        for module, args, msg in (
            (pfsense_virtual_ip_alias, dict(address="192.168.1.242/24", interface="Backup WAN IP"), interface_msg),
            (pfsense_virtual_ip_alias, dict(address="192.168.1.242/32", interface="lo0"), interface_msg),
            (pfsense_virtual_ip_alias, dict(address="2001:db8:0:1::1/64", interface="lan"), interface_msg),
            (pfsense_virtual_ip_other, dict(address="192.168.240.137"), interface_msg),
            (
                pfsense_virtual_ip_carp,
                dict(address="198.51.100.1/24", interface="lan", vhid=20, password="new-carp-password"),
                "address is already used as the local address of a PPPoE server",
            ),
        ):
            self.module = module
            with self.subTest(module=module.__name__, address=args["address"]), set_module_args(args):
                self.execute_module(failed=True, msg=msg)
        self.phpshell.assert_not_called()
