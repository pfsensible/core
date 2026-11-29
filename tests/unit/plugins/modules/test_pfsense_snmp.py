# Copyright: (c) 2026, Romain Tiennot
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import os
import xml.etree.ElementTree as ET

from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args
from ansible_collections.pfsensible.core.plugins.modules import pfsense_snmp
from .pfsense_module import TestPFSenseModule

# What get_possible_listen_ips(true) returns for the fixture
LISTEN_IPS = {
    "wan": "WAN",
    "lan": "LAN",
    "opt1": "GUEST",
    "_llocwan": "WAN IPv6 Link-Local",
    "_lloclan": "LAN IPv6 Link-Local",
    "_vip692a1c0f00001": "192.0.2.1 (CARP LAN)",
    "_vip692a1c0f00002": "2001:db8::1",
    "_vip692a1c0f00003": "198.51.100.10 (Mgmt)",
    "_vip692a1c0f00004": "198.51.100.11 (Mgmt)",
    "lo0": "Localhost",
}
CARP_LAN = "_vip692a1c0f00001"

# The settings of the fixture
CURRENT = dict(
    enable=True,
    pollport=161,
    syslocation="",
    syscontact="",
    rocommunity="fake-community",
    trapenable=False,
    trapserver="",
    trapserverport=162,
    trapstring="",
    modules=["mibii", "netgraph", "pf", "hostres", "ucd", "regex"],
    ipprotocol="inet4",
    bindip=["all"],
)
GUI_MODULES = ["mibii", "netgraph", "pf", "hostres", "ucd", "regex"]
TRAPS = dict(trapenable=True, trapserver="192.0.2.50", trapserverport=1162, trapstring="fake-trap-community")
REDACTED = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"


class TestPFSenseSNMPModule(TestPFSenseModule):
    module = pfsense_snmp

    def setUp(self):
        super(TestPFSenseSNMPModule, self).setUp()
        self.config_file = "pfsense_snmp_config.xml"
        self.load_fixtures()
        self.php.return_value = dict(LISTEN_IPS)

    def run_module(self, changed=False, **params):
        with set_module_args(params):
            return self.changed(changed)

    def assert_invalid(self, message, **params):
        with open(self.tmp_file, "rb") as config:
            before = config.read()
        with set_module_args(params):
            self.assertEqual(self.failed()["msg"], message)
        with open(self.tmp_file, "rb") as config:
            self.assertEqual(config.read(), before)
        self.phpshell.assert_not_called()

    def snmpd(self):
        return ET.parse(self.tmp_file).find("snmpd")

    def fields(self):
        """the fields of <snmpd>, in their order, with the modules as a list"""
        result = []
        for elt in self.snmpd():
            if elt.tag == "modules":
                result.append(("modules", [module.tag for module in elt]))
            else:
                result.append((elt.tag, elt.text or ""))
        return result

    def set_snmpd(self, xml):
        """replace <snmpd> in the configuration, or remove it when xml is None"""
        config = ET.parse(self.tmp_file)
        config.getroot().remove(config.find("snmpd"))
        if xml is not None:
            config.getroot().append(ET.fromstring(xml))
        config.write(self.tmp_file)

    def edit_snmpd(self, **fields):
        """set fields of <snmpd> in the configuration as text. None removes a field."""
        config = ET.parse(self.tmp_file)
        snmpd = config.find("snmpd")
        for field, value in fields.items():
            elt = snmpd.find(field)
            if value is None:
                snmpd.remove(elt)
                continue
            if elt is None:
                elt = ET.SubElement(snmpd, field)
            for child in list(elt):
                elt.remove(child)
            elt.text = value
        config.write(self.tmp_file)

    def assert_applied(self):
        self.phpshell.assert_called_once()
        command = self.phpshell.call_args[0][0]
        self.assertIn('require_once("services.inc");', command)
        self.assertIn("services_snmpd_configure();", command)

    def listen_ips_reads(self):
        return [call for call in self.php.call_args_list if "get_possible_listen_ips(true)" in call[0][0]]

    def test_current_settings_no_change(self):
        result = self.run_module(**CURRENT)
        self.assertEqual(result["commands"], [])
        self.assertFalse(os.path.exists(self.backup_file))
        self.phpshell.assert_not_called()
        # all needs no list of the entries
        self.assertEqual(self.listen_ips_reads(), [])

        self.edit_snmpd(bindip="lan,{0},lo0".format(CARP_LAN))
        params = dict(CURRENT)
        params["bindip"] = ["LAN", "CARP LAN", "Localhost"]
        self.run_module(**params)
        self.assertFalse(os.path.exists(self.backup_file))
        self.assertEqual(len(self.listen_ips_reads()), 1)

    def test_no_option(self):
        # Nothing is saved, even when the page was never saved
        self.set_snmpd("<snmpd><syslocation></syslocation><syscontact></syscontact><rocommunity>public</rocommunity></snmpd>")
        self.run_module()
        self.assertFalse(os.path.exists(self.backup_file))
        self.php.assert_not_called()
        self.phpshell.assert_not_called()

    def test_update_and_repeat(self):
        params = dict(syslocation="Rack 2, Paris", syscontact="noc@example.com", ipprotocol="inet46", bindip=["LAN", "lo0"])
        result = self.run_module(changed=True, **params)
        self.assertEqual(
            result["commands"], ["update snmp snmpd set syslocation='Rack 2, Paris', syscontact='noc@example.com', ipprotocol='inet46', bindip='lan,lo0'"]
        )
        self.assertEqual(
            self.fields(),
            [
                ("syslocation", "Rack 2, Paris"),
                ("syscontact", "noc@example.com"),
                ("rocommunity", "fake-community"),
                ("modules", GUI_MODULES),
                ("enable", ""),
                ("pollport", "161"),
                ("trapserver", ""),
                ("trapserverport", "162"),
                ("trapstring", ""),
                ("ipprotocol", "inet46"),
                ("bindip", "lan,lo0"),
            ],
        )
        self.assertEqual(result["diff"]["before"]["bindip"], "all")
        self.assertEqual(result["diff"]["after"]["bindip"], "lan,lo0")
        self.assert_applied()

        self.phpshell.reset_mock()
        self.assertEqual(self.run_module(**params)["commands"], [])
        self.phpshell.assert_not_called()

    def test_bindip_entries(self):
        cases = [
            (["lan"], "lan"),
            (["Lan"], "lan"),
            (["OPT1"], "opt1"),
            (["GUEST"], "opt1"),
            (["192.0.2.1"], CARP_LAN),
            (["carp lan"], CARP_LAN),
            (["192.0.2.1 (CARP LAN)"], CARP_LAN),
            ([CARP_LAN], CARP_LAN),
            (["2001:db8::1"], "_vip692a1c0f00002"),
            (["198.51.100.11"], "_vip692a1c0f00004"),
            (["Localhost"], "lo0"),
            (["LAN IPv6 Link-Local"], "_lloclan"),
            (["ALL"], "all"),
            # The page stores the entries in the order it lists them
            (["lo0", "CARP LAN", "wan", "lan"], "wan,lan,{0},lo0".format(CARP_LAN)),
            (["lan", "LAN", "Lan"], "lan"),
        ]
        for bindip, stored in cases:
            with self.subTest(bindip=bindip):
                self.load_fixtures()
                self.phpshell.reset_mock()
                result = self.run_module(changed=stored != "all", bindip=bindip)
                self.assertEqual(self.snmpd().findtext("bindip"), stored)
                if stored != "all":
                    self.assertEqual(result["commands"], ["update snmp snmpd set bindip='{0}'".format(stored)])

    def test_bindip_kept_in_its_order(self):
        # The same entries in another order work the same
        self.edit_snmpd(bindip="lo0,lan")
        self.run_module(bindip=["lan", "lo0"])
        self.run_module(changed=True, bindip=["lan", "lo0", "wan"])
        self.assertEqual(self.snmpd().findtext("bindip"), "wan,lan,lo0")

    def test_bindip_invalid(self):
        cases = [
            ("bindip: 'opt9' is not an interface, a virtual IP or lo0 of this firewall", ["lan", "opt9"]),
            ("bindip: '192.0.2.99' is not an interface, a virtual IP or lo0 of this firewall", ["192.0.2.99"]),
            ("bindip: 'CARP' is not an interface, a virtual IP or lo0 of this firewall", ["CARP"]),
            ("bindip: 'Mgmt' matches several entries (_vip692a1c0f00003, _vip692a1c0f00004). Use the internal name.", ["Mgmt"]),
            ("bindip: all cannot be combined with other entries, since pfSense then ignores it", ["all", "lan"]),
            ("bindip needs at least one entry. Use all to listen on all addresses.", []),
        ]
        for message, bindip in cases:
            with self.subTest(bindip=bindip):
                self.assert_invalid(message, bindip=bindip)

    def test_bindip_internal_name_first(self):
        # An internal name wins over the description of another entry
        self.php.return_value = dict(LISTEN_IPS, opt1="WAN")
        self.run_module(changed=True, bindip=["wan"])
        self.assertEqual(self.snmpd().findtext("bindip"), "wan")
        # The page's list has no disabled interface: the description is used
        self.load_fixtures()
        listen_ips = dict(LISTEN_IPS, opt1="WAN")
        del listen_ips["wan"]
        self.php.return_value = listen_ips
        self.run_module(changed=True, bindip=["wan"])
        self.assertEqual(self.snmpd().findtext("bindip"), "opt1")

    def test_bindip_empty_listen_list(self):
        # PHP encodes an empty array as a JSON list
        self.php.return_value = []
        self.assert_invalid("bindip: 'lan' is not an interface, a virtual IP or lo0 of this firewall", bindip=["lan"])

    def test_listen_ips_read_only_for_bindip(self):
        self.run_module(changed=True, syscontact="noc@example.com")
        self.assertEqual(self.listen_ips_reads(), [])

    def test_modules(self):
        result = self.run_module(changed=True, modules=["pf", "mibii"])
        self.assertEqual(result["commands"], ["update snmp snmpd set modules='mibii,pf'"])
        self.assertEqual(dict(self.fields())["modules"], ["mibii", "pf"])
        self.assert_applied()

        # As config_set_path() does, a module turned on is added after the others
        self.run_module(changed=True, modules=["mibii", "bridge", "pf", "regex"])
        self.assertEqual(dict(self.fields())["modules"], ["mibii", "pf", "bridge", "regex"])
        self.run_module(modules=["regex", "pf", "bridge", "mibii"])

        result = self.run_module(changed=True, modules=[])
        self.assertEqual(result["commands"], ["update snmp snmpd set modules=''"])
        modules = self.snmpd().find("modules")
        self.assertEqual(len(modules), 0)
        self.assertFalse((modules.text or "").strip())
        self.run_module(modules=[])

    def test_modules_without_module_saved_by_the_page(self):
        # The page writes the section with no module as an element with only white space in it
        self.edit_snmpd(modules="\n\t\t")
        self.run_module(modules=[])
        self.run_module(changed=True, modules=["mibii"])
        self.assertEqual(dict(self.fields())["modules"], ["mibii"])

    def test_unknown_module_kept(self):
        # The page only sets the modules it knows
        config = ET.parse(self.tmp_file)
        ET.SubElement(config.find("snmpd/modules"), "lm75")
        config.write(self.tmp_file)
        self.run_module(changed=True, modules=["mibii"])
        self.assertEqual(dict(self.fields())["modules"], ["mibii", "lm75"])
        result = self.run_module(changed=True, modules=[])
        self.assertEqual(result["commands"], ["update snmp snmpd set modules=''"])
        self.assertEqual(dict(self.fields())["modules"], ["lm75"])
        self.run_module(modules=[])

    def test_hostres_requires_mibii(self):
        self.assert_invalid("modules: hostres requires mibii, as the page forces", modules=["hostres", "pf"])

    def test_disable_and_enable(self):
        result = self.run_module(changed=True, enable=False)
        self.assertEqual(result["commands"], ["update snmp snmpd set enable=False"])
        self.assertIsNone(self.snmpd().find("enable"))
        self.assert_applied()
        self.phpshell.reset_mock()
        self.run_module(enable=False)
        self.phpshell.assert_not_called()

        # The page only checks the settings of a disabled daemon when it is enabled
        self.run_module(changed=True, syslocation="Room #2")
        self.phpshell.reset_mock()
        self.assert_invalid("Invalid character '#' in syslocation", enable=True)
        self.run_module(changed=True, enable=True, syslocation="Room 2")
        self.assertIsNotNone(self.snmpd().find("enable"))

    def test_enable_checks(self):
        cases = [
            ("Invalid character '#' in syslocation", dict(syslocation="Room #2")),
            ("Invalid character '#' in syscontact", dict(syscontact="noc#1@example.com")),
            ("Invalid character '#' in rocommunity", dict(rocommunity="fake#community")),
            ("Invalid character in syslocation: snmpd only reads printable ASCII characters, without '\"', '$' and '\\'", dict(syslocation="Bâtiment 2")),
            ("Invalid character in syscontact: snmpd only reads printable ASCII characters, without '\"', '$' and '\\'", dict(syscontact='"NOC"')),
            ("Invalid character in rocommunity: snmpd only reads printable ASCII characters, without '\"', '$' and '\\'", dict(rocommunity="fake\\community")),
            ("Invalid character in syslocation: snmpd only reads printable ASCII characters, without '\"', '$' and '\\'", dict(syslocation="Rack 2\nRow 3")),
            # bsnmpd reads a dollar sign as the start of a macro, even inside a string
            ("Invalid character in rocommunity: snmpd only reads printable ASCII characters, without '\"', '$' and '\\'", dict(rocommunity="fake$community")),
            ("Invalid character in syscontact: snmpd only reads printable ASCII characters, without '\"', '$' and '\\'", dict(syscontact="$(read)")),
            ("rocommunity is required when the SNMP daemon is enabled", dict(rocommunity="")),
            ("pollport must be between 1 and 65535", dict(pollport=0)),
            ("pollport must be between 1 and 65535", dict(pollport=65536)),
        ]
        for message, params in cases:
            with self.subTest(params=params):
                self.assert_invalid(message, **params)
        self.run_module(changed=True, syslocation="Rack\t2, Paris (1st floor) [A-3] {x} ~!%&'*+,-./:;<=>?@^_`|")

    def test_enable_checks_stored_settings(self):
        # The page posts every setting, so a stored setting is checked too
        self.edit_snmpd(enable=None, rocommunity="", pollport="")
        self.assert_invalid("rocommunity is required when the SNMP daemon is enabled", enable=True)
        self.assert_invalid("pollport is required when the SNMP daemon is enabled", enable=True, rocommunity="fake-community")
        self.run_module(changed=True, enable=True, rocommunity="fake-community", pollport=161)

    def test_traps(self):
        result = self.run_module(changed=True, _ansible_diff=True, **TRAPS)
        self.assertEqual(
            result["commands"],
            ["update snmp snmpd set trapenable=True, trapserver='192.0.2.50', trapserverport='1162', trapstring='{0}'".format(REDACTED)],
        )
        self.assertEqual(result["diff"]["before"]["trapstring"], "")
        self.assertEqual(result["diff"]["after"]["trapstring"], REDACTED)
        snmpd = self.snmpd()
        self.assertIsNotNone(snmpd.find("trapenable"))
        self.assertEqual(snmpd.findtext("trapserver"), "192.0.2.50")
        self.assertEqual(snmpd.findtext("trapserverport"), "1162")
        self.assertEqual(snmpd.findtext("trapstring"), "fake-trap-community")
        self.assert_applied()
        self.run_module(**TRAPS)

        result = self.run_module(changed=True, trapenable=False)
        self.assertEqual(result["commands"], ["update snmp snmpd set trapenable=False"])
        self.assertIsNone(self.snmpd().find("trapenable"))
        self.assertEqual(self.snmpd().findtext("trapstring"), "fake-trap-community")

    def test_trap_checks(self):
        cases = [
            ("trapserver is required when SNMP traps are enabled", dict(trapserver="")),
            ("trapstring is required when SNMP traps are enabled", dict(trapstring="")),
            ("Invalid character '#' in trapstring", dict(trapstring="fake#trap")),
            ("Invalid character in trapstring: snmpd only reads printable ASCII characters, without '\"', '$' and '\\'", dict(trapstring='fake"trap')),
            ("Invalid character in trapstring: snmpd only reads printable ASCII characters, without '\"', '$' and '\\'", dict(trapstring="fake$trap")),
            ("trapserver must be an IPv4 address or a host name", dict(trapserver="2001:db8::50")),
            ("trapserver must be an IPv4 address or a host name", dict(trapserver="trap server")),
            ("trapserverport must be between 1 and 65535", dict(trapserverport=0)),
            ("trapserverport must be between 1 and 65535", dict(trapserverport=65536)),
        ]
        for message, params in cases:
            with self.subTest(params=params):
                self.assert_invalid(message, **{**TRAPS, **params})
        # Only trapenable is given: the stored trap server is empty
        self.assert_invalid("trapserver is required when SNMP traps are enabled", trapenable=True)
        self.edit_snmpd(trapserver="192.0.2.50", trapserverport="")
        self.assert_invalid("trapserverport is required when SNMP traps are enabled", trapenable=True, trapstring="fake-trap-community")
        self.run_module(changed=True, trapserver="trap-1.example.com", trapstring="fake-trap-community", trapenable=True, trapserverport=162)

    def test_secrets_hidden(self):
        result = self.run_module(changed=True, _ansible_diff=True, rocommunity="new-fake-community")
        self.assertEqual(result["commands"], ["update snmp snmpd set rocommunity='{0}'".format(REDACTED)])
        self.assertEqual(result["diff"]["before"]["rocommunity"], "(previous value)")
        self.assertEqual(result["diff"]["after"]["rocommunity"], REDACTED)
        self.assertNotIn("fake-community", repr(result))
        self.assertEqual(self.snmpd().findtext("rocommunity"), "new-fake-community")

        result = self.run_module(changed=True, _ansible_diff=True, syscontact="noc@example.com", **TRAPS)
        self.assertNotIn("rocommunity", result["commands"][0])
        self.assertEqual(result["diff"]["before"]["rocommunity"], REDACTED)
        self.assertEqual(result["diff"]["after"]["rocommunity"], REDACTED)
        self.assertNotIn("fake-community", repr(result))
        self.assertNotIn("fake-trap-community", repr(result))

        # A cleared string is shown as it is
        result = self.run_module(changed=True, _ansible_diff=True, enable=False, rocommunity="", trapenable=False, trapstring="")
        self.assertEqual(result["commands"], ["update snmp snmpd set enable=False, rocommunity='', trapenable=False, trapstring=''"])
        self.assertEqual(result["diff"]["before"]["rocommunity"], REDACTED)
        self.assertEqual(result["diff"]["after"]["rocommunity"], "")
        self.assertEqual(result["diff"]["before"]["trapstring"], REDACTED)
        self.assertEqual(result["diff"]["after"]["trapstring"], "")

    def test_factory_configuration(self):
        # pfSense's default configuration, before the page is saved
        self.set_snmpd("<snmpd><syslocation></syslocation><syscontact></syscontact><rocommunity>public</rocommunity></snmpd>")
        result = self.run_module(changed=True, enable=True, rocommunity="fake-community")
        self.assertEqual(
            self.fields(),
            [
                ("syslocation", ""),
                ("syscontact", ""),
                ("rocommunity", "fake-community"),
                ("modules", GUI_MODULES),
                ("pollport", "161"),
                ("trapserver", ""),
                ("trapserverport", "162"),
                ("trapstring", ""),
                ("ipprotocol", "inet4"),
                ("bindip", "all"),
                ("enable", ""),
            ],
        )
        self.assertEqual(
            result["commands"],
            [
                "update snmp snmpd set enable=True, pollport='161', rocommunity='{0}', trapserver='', trapserverport='162', trapstring='', "
                "modules='mibii,netgraph,pf,hostres,ucd,regex', ipprotocol='inet4', bindip='all'".format(REDACTED)
            ],
        )
        self.assert_applied()
        self.run_module(**CURRENT)

    def test_no_snmpd_section(self):
        # The page then sets the community public and the port 161
        self.set_snmpd(None)
        self.run_module(changed=True, syscontact="noc@example.com")
        self.assertEqual(
            self.fields(),
            [
                ("rocommunity", "public"),
                ("pollport", "161"),
                ("modules", GUI_MODULES),
                ("syslocation", ""),
                ("syscontact", "noc@example.com"),
                ("trapserver", ""),
                ("trapserverport", "162"),
                ("trapstring", ""),
                ("ipprotocol", "inet4"),
                ("bindip", "all"),
            ],
        )
        self.run_module(syscontact="noc@example.com")

    def test_other_settings_kept(self):
        # The page keeps the write community, which it no longer shows
        self.edit_snmpd(rwenable="", rwcommunity="fake-rw")
        result = self.run_module(changed=True, _ansible_diff=True, syscontact="noc@example.com")
        self.assertIsNotNone(self.snmpd().find("rwenable"))
        self.assertEqual(self.snmpd().findtext("rwcommunity"), "fake-rw")
        # The diff hides it too
        self.assertEqual(result["diff"]["before"]["rwcommunity"], REDACTED)
        self.assertEqual(result["diff"]["after"]["rwcommunity"], REDACTED)
        self.assertNotIn("fake-rw", repr(result))

    def test_check_mode(self):
        result = self.run_module(changed=True, _ansible_check_mode=True, enable=False, bindip=["lan"], modules=["mibii"])
        self.assertEqual(result["commands"], ["update snmp snmpd set enable=False, modules='mibii', bindip='lan'"])
        self.assertEqual(self.snmpd().findtext("bindip"), "all")
        self.assertIsNotNone(self.snmpd().find("enable"))
        self.assertFalse(os.path.exists(self.backup_file))
        self.phpshell.assert_not_called()
