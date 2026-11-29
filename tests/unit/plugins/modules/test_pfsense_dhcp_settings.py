# Copyright: (c) 2026, Romain Tiennot
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from base64 import b64decode, b64encode
import json
import os
import xml.etree.ElementTree as ET

from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args
from ansible_collections.pfsensible.core.plugins.modules import pfsense_dhcp_settings
from ansible_collections.pfsensible.core.plugins.module_utils.dhcp_common import DHCP_DNS_APPLY_PHP, DHCP6_DNS_APPLY_PHP
from .pfsense_module import TestPFSenseModule

KEA_CONFIG = {"option-def": [{"name": "unifi-inform", "code": 2, "space": "vendor-encapsulated-options-space", "type": "string"}]}
HA = "<ha><enable></enable><role>primary</role><localip>192.0.2.1</localip><remoteip>192.0.2.2</remoteip><remotename>fw2</remotename></ha>"


def b64(text):
    return b64encode(text.encode()).decode()


class TestPFSenseDHCPSettingsModule(TestPFSenseModule):
    module = pfsense_dhcp_settings

    def setUp(self):
        super(TestPFSenseDHCPSettingsModule, self).setUp()
        self.write_config()

    def write_config(self, sections="<kea></kea><kea6></kea6>"):
        with open(self.tmp_file, "w") as config:
            config.write("<pfsense><version>24.0</version><dhcpbackend>kea</dhcpbackend>{0}</pfsense>".format(sections))

    def run_module(self, changed=False, **params):
        self.phpshell.reset_mock()
        with set_module_args(params):
            return self.changed(changed)

    def stored(self, root="kea"):
        elt = ET.parse(self.tmp_file).find(root)
        return None if elt is None else {child.tag: child.text or "" for child in elt}

    def php_command(self):
        self.phpshell.assert_called_once()
        return self.phpshell.call_args[0][0]

    def test_dns_registration_on_and_off(self):
        """the DNS registrations are stored as empty elements, and reconfigure the DNS Resolver"""
        result = self.run_module(changed=True, dnsreg=True, earlydnsreg=True)
        self.assertEqual(result["commands"], ["update dhcp_settings kea set dnsreg=True, earlydnsreg=True"])
        self.assertEqual(self.stored(), dict(dnsreg="", earlydnsreg=""))
        self.assertEqual(self.php_command(), DHCP_DNS_APPLY_PHP)
        self.assertEqual(self.run_module(dnsreg=True, earlydnsreg=True)["commands"], [])
        self.phpshell.assert_not_called()
        self.assertEqual(self.run_module(earlydnsreg=True)["commands"], [])

        result = self.run_module(changed=True, dnsreg=False)
        self.assertEqual(result["commands"], ["update dhcp_settings kea set dnsreg=False"])
        self.assertEqual(self.stored(), dict(earlydnsreg=""))
        self.assertEqual(self.php_command(), DHCP_DNS_APPLY_PHP)
        result = self.run_module(changed=True, dnsreg=False, earlydnsreg=False)
        self.assertEqual(result["commands"], ["update dhcp_settings kea set earlydnsreg=False"])
        self.assertEqual(self.stored(), {})

    def test_custom_kea_config(self):
        """the custom configuration is stored base64 encoded, compared as a JSON object, and removed when empty"""
        result = self.run_module(changed=True, custom_kea_config=KEA_CONFIG)
        self.assertEqual(result["commands"], ["update dhcp_settings kea set custom_kea_config='{0}'".format(json.dumps(KEA_CONFIG, sort_keys=True))])
        self.assertEqual(self.stored()["custom_kea_config"], b64(json.dumps(KEA_CONFIG, indent=4)))
        command = self.php_command()
        self.assertIn('services_dhcpd_configure("inet");\nclear_subsystem_dirty("dhcpd");', command)
        self.assertNotIn("services_unbound_configure", command)
        self.assertEqual(self.run_module(custom_kea_config=KEA_CONFIG)["commands"], [])
        self.phpshell.assert_not_called()
        self.assertEqual(self.run_module(dnsreg=False)["commands"], [])

        result = self.run_module(changed=True, custom_kea_config={})
        self.assertEqual(result["commands"], ["update dhcp_settings kea set custom_kea_config='{}'"])
        self.assertEqual(self.stored(), {})
        self.assertEqual(self.run_module(custom_kea_config={})["commands"], [])

    def test_custom_kea_config_typed_in_the_web_gui(self):
        """the text typed in the web GUI is kept when it holds the same object"""
        typed = (
            '{\n  "option-def": [\n    {\n      "name": "unifi-inform",\n      "code": 2,\n'
            '      "space": "vendor-encapsulated-options-space",\n      "type": "string"\n    }\n  ]\n}'
        )
        self.write_config("<kea><custom_kea_config>{0}</custom_kea_config></kea>".format(b64(typed)))
        self.assertEqual(self.run_module(custom_kea_config=KEA_CONFIG, dnsreg=False, earlydnsreg=False)["commands"], [])
        self.assertEqual(self.stored()["custom_kea_config"], b64(typed))

        changed = {"option-def": [dict(KEA_CONFIG["option-def"][0], code=3)]}
        result = self.run_module(changed=True, custom_kea_config=changed, _ansible_diff=True)
        self.assertEqual(result["diff"]["before"]["custom_kea_config"], b64(typed))
        self.assertEqual(json.loads(b64decode(self.stored()["custom_kea_config"])), changed)

    def test_custom_kea_config_not_an_object(self):
        """the web GUI wants a JSON object"""
        with set_module_args(dict(custom_kea_config='["option-def"]')):
            self.assertIn("custom_kea_config", self.failed()["msg"])

    def test_dhcpv6(self):
        """the DHCPv6 settings are in kea6, and applied as the DHCPv6 page does"""
        self.write_config("<kea>{0}</kea><kea6></kea6>".format(HA))
        result = self.run_module(changed=True, ipprotocol="inet6", dnsreg=True)
        self.assertEqual(result["commands"], ["update dhcp_settings kea6 set dnsreg=True"])
        self.assertEqual(self.stored("kea6"), dict(dnsreg=""))
        self.assertNotIn("dnsreg", self.stored())
        self.assertEqual(self.php_command(), DHCP6_DNS_APPLY_PHP)

        self.run_module(changed=True, ipprotocol="inet6", custom_kea_config=KEA_CONFIG)
        self.assertIn('services_dhcpd_configure("inet6");\nclear_subsystem_dirty("dhcpd6");', self.php_command())

    def test_missing_section(self):
        """without a kea section, today's settings give no change and create nothing, as the web GUI does"""
        self.write_config("")
        self.assertEqual(self.run_module(dnsreg=False, earlydnsreg=False, custom_kea_config={})["commands"], [])
        self.assertFalse(os.path.exists(self.backup_file))
        self.assertIsNone(self.stored())

        result = self.run_module(changed=True, earlydnsreg=True)
        self.assertEqual(result["commands"], ["update dhcp_settings kea set earlydnsreg=True"])
        self.assertEqual(self.stored(), dict(earlydnsreg=""))

    def test_high_availability_kept(self):
        """the High Availability section is left as it is"""
        self.write_config("<kea>{0}</kea>".format(HA))
        self.run_module(changed=True, dnsreg=True, custom_kea_config=KEA_CONFIG)
        ha = ET.parse(self.tmp_file).find("kea/ha")
        self.assertEqual([(child.tag, child.text) for child in ha], [(child.tag, child.text) for child in ET.fromstring(HA)])

    def test_nothing_to_do(self):
        """with no option but ipprotocol, nothing is read nor written"""
        self.write_config("")
        self.assertEqual(self.run_module(ipprotocol="inet6")["commands"], [])
        self.phpshell.assert_not_called()
        self.assertFalse(os.path.exists(self.backup_file))

    def test_check_mode(self):
        """check mode reports the change and writes nothing"""
        result = self.run_module(changed=True, dnsreg=True, custom_kea_config=KEA_CONFIG, _ansible_check_mode=True)
        self.assertEqual(len(result["commands"]), 1)
        self.phpshell.assert_not_called()
        self.assertEqual(self.stored(), {})
