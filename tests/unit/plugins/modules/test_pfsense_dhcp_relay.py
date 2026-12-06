# Copyright: (c) 2026, the pfsensible.core contributors
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from pathlib import Path
import xml.etree.ElementTree as ET

from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args
from ansible_collections.pfsensible.core.plugins.modules import pfsense_dhcp_relay
from .pfsense_module import TestPFSenseModule


class TestPFSenseDHCPRelayModule(TestPFSenseModule):
    module = pfsense_dhcp_relay

    def setUp(self):
        super(TestPFSenseDHCPRelayModule, self).setUp()
        self.write_config()

    def write_config(self, sections=""):
        Path(self.tmp_file).write_text(
            "<pfsense><version>24.0</version><interfaces>"
            "<lan><descr>Guest</descr><enable/><ipaddr>192.0.2.1</ipaddr><ipaddrv6>2001:db8::1</ipaddrv6></lan>"
            "<opt1><descr>Lab</descr><enable/><ipaddr>198.51.100.1</ipaddr></opt1>"
            "<opt2><descr>Spare</descr></opt2>"
            "</interfaces><virtualip>"
            "<vip><mode>carp</mode><uniqid>guestvip</uniqid><descr>Guest VIP</descr><subnet>192.0.2.2</subnet></vip>"
            "<vip><mode>ipalias</mode><uniqid>aliasvip</uniqid><descr>Alias VIP</descr><subnet>192.0.2.3</subnet></vip>"
            f"</virtualip>{sections}</pfsense>",
            encoding="utf-8",
        )

    def run_module(self, changed=False, **params):
        self.phpshell.reset_mock()
        with set_module_args(params):
            return self.changed(changed)

    def assert_invalid(self, message, **params):
        original = Path(self.tmp_file).read_bytes()
        self.phpshell.reset_mock()
        with set_module_args(params):
            self.assertIn(message, self.failed()["msg"])
        self.assertEqual(Path(self.tmp_file).read_bytes(), original)
        self.phpshell.assert_not_called()

    def test_ipv4_lifecycle(self):
        params = dict(enable=True, interface=["Guest", "opt1"], server=["192.0.2.10", "192.0.2.11"], agentoption=True, carpstatusvip="Guest VIP")
        self.run_module(changed=True, **params)
        relay = ET.parse(self.tmp_file).find("dhcrelay")
        self.assertEqual(
            {child.tag: child.text for child in relay},
            dict(enable=None, interface="lan,opt1", server="192.0.2.10,192.0.2.11", agentoption=None, carpstatusvip="_vipguestvip"),
        )
        self.phpshell.assert_called_once()
        command = self.phpshell.call_args[0][0]
        self.assertIn("services_dhcrelay_configure();", command)
        self.assertIn("filter_configure();", command)

        original = Path(self.tmp_file).read_bytes()
        self.run_module(**params)
        self.assertEqual(Path(self.tmp_file).read_bytes(), original)
        self.phpshell.assert_not_called()

        self.run_module(changed=True, enable=False, _ansible_check_mode=True)
        self.assertEqual(Path(self.tmp_file).read_bytes(), original)
        self.phpshell.assert_not_called()

        self.run_module(changed=True, enable=False, agentoption=False, carpstatusvip="none")
        relay = ET.parse(self.tmp_file).find("dhcrelay")
        self.assertIsNone(relay.find("enable"))
        self.assertIsNone(relay.find("agentoption"))
        self.assertEqual(relay.findtext("interface"), "lan,opt1")
        self.assertEqual(relay.findtext("server"), "192.0.2.10,192.0.2.11")
        self.assertEqual(relay.findtext("carpstatusvip"), "none")
        self.run_module(enable=False, agentoption=False, carpstatusvip="none")
        self.phpshell.assert_not_called()

        self.run_module(changed=True, enable=True)
        self.assert_invalid("requires at least one", server=[])
        self.run_module(changed=True, enable=False, interface=[], server=[])
        relay = ET.parse(self.tmp_file).find("dhcrelay")
        self.assertIsNone(relay.find("interface"))
        self.assertIsNone(relay.find("server"))
        self.run_module(enable=False, interface=[], server=[])

    def test_ipv6_uses_independent_config_and_apply_hook(self):
        self.write_config("<dhcpd><lan><enable/></lan></dhcpd><dhcrelay><server>192.0.2.10</server></dhcrelay>")
        params = dict(ipprotocol="inet6", enable=True, interface=["lan"], server=["2001:db8::10"])
        self.run_module(changed=True, **params)
        config = ET.parse(self.tmp_file)
        self.assertEqual(config.findtext("dhcrelay/server"), "192.0.2.10")
        self.assertIsNotNone(config.find("dhcrelay6/enable"))
        self.assertEqual(config.findtext("dhcrelay6/interface"), "lan")
        self.assertEqual(config.findtext("dhcrelay6/server"), "2001:db8::10")
        self.phpshell.assert_called_once()
        command = self.phpshell.call_args[0][0]
        self.assertIn("services_dhcrelay6_configure();", command)
        self.assertNotIn("filter_configure();", command)
        self.run_module(**params)
        self.phpshell.assert_not_called()

    def test_invalid_settings(self):
        self.assert_invalid("requires at least one", enable=True, interface=["Guest"])
        self.assert_invalid("requires at least one", enable=True, server=["192.0.2.10"])
        self.assert_invalid("is not a valid interface", interface=["missing"])
        self.assert_invalid("valid IPv4 address", server=["2001:db8::10"])
        self.assert_invalid("valid IPv6 address", ipprotocol="inet6", server=["192.0.2.10"])
        self.assert_invalid("valid IPv6 address", ipprotocol="inet6", server=["fe80::10%lan"])
        self.assert_invalid("must identify a CARP virtual IP", carpstatusvip="Alias VIP")
        self.assert_invalid("must identify a CARP virtual IP", ipprotocol="inet6", carpstatusvip="192.0.2.2")

    def test_server_conflict_checks_enabled_interfaces_and_selected_family(self):
        self.write_config("<dhcpd><opt2><enable/></opt2></dhcpd><dhcpdv6><lan><enable/></lan></dhcpdv6>")
        self.assert_invalid("Disable the inet6 DHCP server on 'lan'", ipprotocol="inet6", enable=True, interface=["lan"], server=["2001:db8::10"])
        self.run_module(changed=True, enable=True, interface=["lan"], server=["192.0.2.10"])

        self.write_config("<dhcpd><opt1><enable/></opt1></dhcpd>")
        self.assert_invalid("Disable the inet DHCP server on 'opt1'", enable=True, interface=["lan"], server=["192.0.2.10"])

    def test_no_settings_or_disabled_by_default(self):
        original = Path(self.tmp_file).read_bytes()
        self.run_module(ipprotocol="inet6")
        self.run_module(enable=False)
        self.assertEqual(Path(self.tmp_file).read_bytes(), original)
        self.phpshell.assert_not_called()
