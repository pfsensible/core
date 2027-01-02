# Copyright: (c) 2018, Frederic Bor <frederic.bor@wanadoo.fr>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from base64 import b64decode
import json
import re
import xml.etree.ElementTree as ET

from ansible_collections.community.internal_test_tools.tests.unit.compat.mock import patch
from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args
from ansible_collections.pfsensible.core.plugins.modules import pfsense_aggregate
from .pfsense_module import TestPFSenseModule


class TestPFSenseAggregateModule(TestPFSenseModule):
    module = pfsense_aggregate

    def __init__(self, *args, **kwargs):
        super(TestPFSenseAggregateModule, self).__init__(*args, **kwargs)
        self.config_file = "pfsense_aggregate_config.xml"

    def assert_find_alias(self, alias):
        """test if an alias exist"""
        self.load_xml_result()
        parent_tag = self.xml_result.find("aliases")
        if parent_tag is None:
            self.fail("Unable to find tag aliases")

        tag = self.find_xml_tag(parent_tag, dict(name=alias))
        if tag is None:
            self.fail("Alias not found: " + alias)

    def assert_not_find_alias(self, alias):
        """test if an alias does not exist"""
        self.load_xml_result()
        parent_tag = self.xml_result.find("aliases")
        if parent_tag is None:
            self.fail("Unable to find tag aliases")

        tag = self.find_xml_tag(parent_tag, dict(name=alias))
        if tag is not None:
            self.fail("Alias found: " + alias)

    def assert_find_rule(self, rule, interface):
        """test if a rule exist on interface"""
        self.load_xml_result()
        parent_tag = self.xml_result.find("filter")
        if parent_tag is None:
            self.fail("Unable to find tag filter")

        tag = self.find_xml_tag(parent_tag, dict(descr=rule, interface=interface))
        if tag is None:
            self.fail("Rule not found: " + rule)
        return tag

    def assert_not_find_rule(self, rule, interface):
        """test if a rule does not exist on interface"""
        self.load_xml_result()
        parent_tag = self.xml_result.find("filter")
        if parent_tag is None:
            self.fail("Unable to find tag filter")

        tag = self.find_xml_tag(parent_tag, dict(descr=rule, interface=interface))
        if tag is not None:
            self.fail("Rule found: " + rule + " on " + interface)

    def assert_find_rule_separator(self, separator, interface):
        """test if a rule separator exist on interface"""
        self.load_xml_result()
        interface = self.unalias_interface(interface)
        parent_tag = self.xml_result.find("filter")
        if parent_tag is None:
            self.fail("Unable to find tag filter")

        separators_elt = parent_tag.find("separator")
        if parent_tag is None:
            self.fail("Unable to find tag separator")

        interface_elt = separators_elt.find(interface)
        if parent_tag is None:
            self.fail("Unable to find tag " + interface)

        tag = self.find_xml_tag(interface_elt, dict(text=separator))
        if tag is None:
            self.fail("Separator not found: " + separator)

    def assert_not_find_rule_separator(self, separator, interface):
        """test if a rule separator dost exist on interface"""
        self.load_xml_result()
        interface = self.unalias_interface(interface)
        parent_tag = self.xml_result.find("filter")
        if parent_tag is None:
            self.fail("Unable to find tag filter")

        separators_elt = parent_tag.find("separator")
        if parent_tag is None:
            self.fail("Unable to find tag separator")

        interface_elt = separators_elt.find(interface)
        if parent_tag is None:
            self.fail("Unable to find tag " + interface)

        tag = self.find_xml_tag(interface_elt, dict(text=separator))
        if tag is not None:
            self.fail("Separator found: " + separator)

    def assert_find_vlan(self, interface, vlan_id):
        """test if a vlan exist"""
        self.load_xml_result()
        parent_tag = self.xml_result.find("vlans")
        if parent_tag is None:
            self.fail("Unable to find tag vlans")

        elt_filter = {}
        elt_filter["if"] = interface
        elt_filter["tag"] = vlan_id
        tag = self.find_xml_tag(parent_tag, elt_filter)
        if tag is None:
            self.fail("Vlan not found: {0}.{1}".format(interface, vlan_id))

    def assert_not_find_vlan(self, interface, vlan_id):
        """test if an vlan does not exist"""
        self.load_xml_result()
        parent_tag = self.xml_result.find("vlans")
        if parent_tag is None:
            self.fail("Unable to find tag vlans")

        elt_filter = {}
        elt_filter["if"] = interface
        elt_filter["vlan_id"] = vlan_id
        tag = self.find_xml_tag(parent_tag, elt_filter)
        if tag is not None:
            self.fail("Vlan found: {0}.{1}".format(interface, vlan_id))

    ############
    # as we rely on sub modules for modifying the xml
    # we dont perform extensive checks on the xml modifications
    # we just test if elements are created or deleted, and the respective output
    def test_alias_only_apply_failure(self):
        self.phpshell.return_value = (13, "private output", "filter failed")
        self.load_fixtures()
        with set_module_args(dict(aggregated_aliases=[dict(name="one_host", type="host", address="10.9.8.7")])):
            result = self.failed()
        self.assert_find_alias("one_host")
        self.assertTrue(result["changed"])
        self.assertEqual(result["rc"], 13)
        self.assertEqual(result["stderr"], "filter failed")
        self.assertNotIn("private output", repr(result))
        self.assertIn("else { exit(1); }", self.phpshell.call_args[0][0])

    def test_aggregate_aliases(self):
        """test creation of a some aliases"""
        args = dict(
            purge_aliases=False,
            aggregated_aliases=[
                dict(name="one_host", type="host", address="10.9.8.7"),
                dict(name="another_host", type="host", address="10.9.8.6"),
                dict(name="one_server", type="host", address="192.168.1.165", descr="", detail=""),
                dict(name="port_ssh", type="port", address="2222"),
                dict(name="port_dns", state="absent"),
            ],
        )
        with set_module_args(args):
            result = self.execute_module(changed=True)
            result_aliases = []
            result_aliases.append("create alias 'one_host', type='host', address='10.9.8.7'")
            result_aliases.append("create alias 'another_host', type='host', address='10.9.8.6'")
            result_aliases.append("update alias 'port_ssh' set address='2222'")
            result_aliases.append("delete alias 'port_dns'")

            self.assertEqual(result["result_aliases"], result_aliases)
            self.assertNotIn("diff", result)
            self.assert_find_alias("one_host")
            self.assert_find_alias("another_host")
            self.assert_find_alias("one_server")
            self.assert_find_alias("port_ssh")
            self.assert_find_alias("port_http")
            self.assert_not_find_alias("port_dns")

    def test_aggregate_aliases_checkmode(self):
        """test creation of a some aliases with check_mode"""
        args = dict(
            purge_aliases=False,
            aggregated_aliases=[
                dict(name="one_host", type="host", address="10.9.8.7"),
                dict(name="another_host", type="host", address="10.9.8.6"),
                dict(name="one_server", type="host", address="192.168.1.165", descr="", detail=""),
                dict(name="port_ssh", type="port", address="2222"),
                dict(name="port_dns", state="absent"),
            ],
            _ansible_check_mode=True,
            _ansible_diff=True,
            aggregated_vlans=[dict(vlan_id=100, interface="vmx0", descr="voice")],
        )
        with set_module_args(args):
            result = self.execute_module(changed=True)
            result_aliases = []
            result_aliases.append("create alias 'one_host', type='host', address='10.9.8.7'")
            result_aliases.append("create alias 'another_host', type='host', address='10.9.8.6'")
            result_aliases.append("update alias 'port_ssh' set address='2222'")
            result_aliases.append("delete alias 'port_dns'")

            self.assertEqual(result["result_aliases"], result_aliases)
            before, after = result["diff"]["before"], result["diff"]["after"]
            self.assertEqual(set(before), {"aliases", "vlans"})
            self.assertEqual(set(after), set(before))
            before_aliases = {alias["name"]: alias["address"] for alias in before["aliases"]}
            after_aliases = {alias["name"]: alias["address"] for alias in after["aliases"]}
            self.assertEqual(before_aliases, dict(port_ssh="22", port_http="80", one_server="192.168.1.165", port_dns="51"))
            self.assertEqual(after_aliases, dict(port_ssh="2222", port_http="80", one_server="192.168.1.165", one_host="10.9.8.7", another_host="10.9.8.6"))
            self.assertEqual(before["vlans"][0]["descr"], "")
            self.assertEqual(after["vlans"][0]["descr"], "voice")
            self.assertFalse(self.load_xml_result())
            self.phpshell.assert_not_called()

    def test_aggregate_virtual_ips_redact_carp_password(self):
        password = "fixture-carp-password"
        self.phpshell.return_value = (0, f"ifconfig vhid 11 pass {password}", "")
        self.load_fixtures()
        tree = ET.parse(self.tmp_file)
        tree.getroot().remove(tree.find("virtualip"))
        tree.write(self.tmp_file, encoding="utf-8", short_empty_elements=False)

        with set_module_args(
            dict(
                _ansible_diff=True,
                aggregated_virtual_ip_carps=[dict(address="192.0.2.11/24", interface="lan", vhid=11, password=password)],
                aggregated_virtual_ip_aliases=[dict(address="192.0.2.12/24", interface="192.0.2.11")],
            )
        ):
            result = self.changed(True)

        carp, alias = result["diff"]["after"]["virtual_ips"]
        self.assertEqual(carp["password"], "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER (1)")
        self.assertEqual(alias["interface"], "_vip" + carp["uniqid"])
        self.assertNotIn(password, json.dumps(result))
        self.phpshell.assert_called_once()

    def test_aggregate_virtual_ip_purge_keeps_referenced_parent_and_other_modes(self):
        self.load_fixtures()
        tree = ET.parse(self.tmp_file)
        vips = tree.find("virtualip")
        entries = [
            dict(subnet="192.0.2.11", subnet_bits="24", mode="carp", type="single", interface="lan", descr="Test CARP", uniqid="testcarp", vhid="11"),
            dict(subnet="192.0.2.12", subnet_bits="24", mode="ipalias", type="single", interface="_viptestcarp", uniqid="testalias"),
            dict(subnet="192.0.2.13", subnet_bits="32", mode="proxyarp", type="single", interface="lan", uniqid="testproxy"),
            dict(subnet="192.0.2.14", subnet_bits="32", mode="ipalias", type="single", interface="wan", uniqid="testwan"),
        ]
        for fields in entries:
            entry = ET.SubElement(vips, "vip")
            for name, value in fields.items():
                ET.SubElement(entry, name).text = value
        tree.write(self.tmp_file, encoding="utf-8", short_empty_elements=False)

        with set_module_args(
            dict(
                interface_filter="LAN",
                purge_virtual_ips=True,
                aggregated_virtual_ip_aliases=[
                    dict(address="192.0.2.12/24", interface="Test CARP"),
                    dict(address="192.0.2.14/32", interface="lan"),
                ],
            )
        ):
            self.changed(True)

        saved = ET.parse(self.tmp_file).findall("virtualip/vip")
        self.assertEqual([(entry.findtext("subnet"), entry.findtext("interface")) for entry in saved], [(e["subnet"], e["interface"]) for e in entries])

        with set_module_args(
            dict(
                interface_filter="LAN",
                purge_virtual_ips=True,
                aggregated_virtual_ip_aliases=[dict(address="192.0.2.15/24", interface="Test CARP")],
            )
        ):
            self.changed(True)

        saved = {entry.findtext("subnet"): entry.findtext("interface") for entry in ET.parse(self.tmp_file).findall("virtualip/vip")}
        self.assertEqual(saved, {"192.0.2.11": "lan", "192.0.2.13": "lan", "192.0.2.14": "wan", "192.0.2.15": "_viptestcarp"})

    def test_aggregate_interface_gateway(self):
        self.php.return_value = {"vmx0": {}}
        args = dict(
            _ansible_diff=True,
            aggregated_interfaces=[
                dict(
                    descr="WAN",
                    interface="vmx0",
                    enable=True,
                    ipv4_type="static",
                    ipv4_address="192.0.2.10",
                    ipv4_gateway="UPSTREAM_GW",
                    ipv4_gateway_address="192.0.2.1",
                ),
            ],
        )
        with set_module_args(args):
            result = self.execute_module(changed=True)
        self.assertIn("create gateway 'UPSTREAM_GW', interface='WAN', gateway='192.0.2.1'", result["result_interfaces"])
        self.assertNotIn("UPSTREAM_GW", [gateway["name"] for gateway in result["diff"]["before"]["gateways"]])
        self.assertIn("UPSTREAM_GW", [gateway["name"] for gateway in result["diff"]["after"]["gateways"]])
        self.assertEqual(result["diff"]["after"]["interfaces"]["wan"]["gateway"], "UPSTREAM_GW")
        self.assert_xml_elt_dict("gateways", {"name": "UPSTREAM_GW"}, {"interface": "wan", "gateway": "192.0.2.1"})
        self.assertEqual(self.xml_result.findtext("interfaces/wan/gateway"), "UPSTREAM_GW")

    def test_aggregate_assigns_new_vlan_to_interface(self):
        self.load_fixtures()

        def php_response(command):
            if "get_interface_list()" in command:
                # The new VLAN exists only in the in-memory XML until the aggregate is saved.
                return {"vmx0": {}}
            return ["autoselect"]

        self.php.side_effect = php_response
        args = dict(
            aggregated_vlans=[dict(vlan_id=101, interface="vmx0", descr="voice")],
            aggregated_interfaces=[dict(descr="VOICE", interface="vmx0.101", enable=True)],
        )
        with set_module_args(dict(args, _ansible_check_mode=True)):
            preview = self.changed(True)
        self.assertFalse(self.load_xml_result())
        self.phpshell.assert_not_called()

        with set_module_args(args):
            result = self.changed(True)
        self.assertEqual(result["result_vlans"], preview["result_vlans"])
        self.assertEqual(result["result_interfaces"], preview["result_interfaces"])
        self.assert_find_vlan("vmx0", "101")
        interface = self.find_xml_tag(self.xml_result.find("interfaces"), {"descr": "VOICE", "if": "vmx0.101"})
        self.assertIsNotNone(interface)
        self.phpshell.assert_called_once()
        php = self.phpshell.call_args[0][0]
        self.assertLess(php.index("interface_vlan_configure("), php.index(f"interface_configure('{interface.tag}', true)"))

        self.phpshell.reset_mock()
        with set_module_args(args):
            result = self.changed(False)
        self.assertEqual(result["result_vlans"], [])
        self.assertEqual(result["result_interfaces"], [])
        self.phpshell.assert_not_called()

    def test_aggregate_pppoe_over_staged_vlan(self):
        self.load_fixtures()
        self.php.side_effect = lambda command: {"vmx0": {}} if "get_interface_list()" in command else []
        args = dict(
            aggregated_vlans=[dict(vlan_id=101, interface="vmx0", descr="ISP")],
            aggregated_interfaces=[
                dict(descr="WAN2", interface="vmx0.101", enable=True, ipv4_type="pppoe", pppoe_username="isp-user", pppoe_password="isp-password"),
            ],
            _ansible_diff=True,
        )
        with set_module_args(dict(args, _ansible_check_mode=True)):
            preview = self.changed(True)
        self.assertFalse(self.load_xml_result())
        self.phpshell.assert_not_called()
        self.assertEqual(preview["diff"]["after"]["pppoe"][0]["ports"], "vmx0.101")
        for secret in ("isp-password", "aXNwLXBhc3N3b3Jk"):
            self.assertNotIn(secret, str(preview))

        with set_module_args(args):
            self.changed(True)
        config = ET.parse(self.tmp_file)
        interface = config.find("interfaces/*[descr='WAN2']")
        self.assertEqual(interface.findtext("if"), "pppoe0")
        self.assertEqual(config.findtext("ppps/ppp/password"), "aXNwLXBhc3N3b3Jk")
        php = self.phpshell.call_args.args[0]
        self.assertLess(php.index("interface_vlan_configure("), php.index(f"interface_configure('{interface.tag}', true)"))
        with set_module_args(args):
            self.changed(False)

    def test_aggregate_tracks_staged_dhcp6_interface(self):
        self.load_fixtures()
        self.php.return_value = {"vmx0": {}, "vmx1": {}, "vmx0.100": {}}
        wan = dict(descr="WAN", interface="vmx0", enable=True, ipv4_type="dhcp", ipv6_type="dhcp6", dhcp6_prefix_delegation_size="56")
        lan = dict(descr="LAN", interface="vmx1", enable=True, ipv4_type="static", ipv4_address="192.168.1.1")
        lan_track = dict(lan, ipv6_type="track_interface", ipv6_interface="WAN", ipv6_prefix_id=0)
        args = dict(aggregated_interfaces=[wan, lan_track])
        with set_module_args(dict(args, _ansible_check_mode=True)):
            self.changed(True)
        self.assertFalse(self.load_xml_result())
        self.phpshell.assert_not_called()

        with set_module_args(args):
            self.changed(True)
        self.assertTrue(self.load_xml_result())
        self.assertEqual(self.xml_result.findtext("interfaces/wan/dhcp6-ia-pd-len"), "8")
        self.assertEqual(self.xml_result.findtext("interfaces/lan/ipaddrv6"), "track6")
        self.assertEqual(self.xml_result.findtext("interfaces/lan/track6-interface"), "wan")
        self.assertEqual(self.xml_result.findtext("interfaces/lan/track6-prefix-id"), "0")
        php = self.phpshell.call_args.args[0]
        dhcp6 = php.index("if (interface_dhcpv6_configure('wan', $track_parent) !== 0) exit(1);")
        self.assertLess(php.index("interface_configure('lan', true)"), dhcp6)
        self.assertLess(dhcp6, php.index("reset_dhcp6client_process(get_real_interface('wan', 'inet6'));"))
        self.assertLess(php.index("if (services_snmpd_configure() != 0) exit(1);"), php.index("clear_subsystem_dirty('interfaces');"))

        self.phpshell.reset_mock()
        with set_module_args(args):
            self.changed(False)
        self.phpshell.assert_not_called()

        downstream = dict(descr="VOICE", interface="vmx0.100", ipv6_type="track_interface", ipv6_interface="wan")
        with set_module_args(dict(aggregated_interfaces=[downstream])):
            self.assertEqual(self.failed()["msg"], "IPv6 prefix ID 0 on wan is already used by LAN.")
        with set_module_args(dict(aggregated_interfaces=[dict(downstream, ipv6_prefix_id=256)])):
            self.assertEqual(self.failed()["msg"], "ipv6_prefix_id is out of range for the tracked interface's delegated prefix.")
        self.phpshell.assert_not_called()

        with set_module_args(dict(aggregated_interfaces=[lan])):
            self.changed(True)
        config = ET.parse(self.tmp_file)
        self.assertIsNone(config.find("interfaces/lan/track6-interface"))
        self.assertIsNone(config.find("interfaces/lan/track6-prefix-id"))
        self.assertIn("interface_dhcpv6_configure('wan', $track_parent)", self.phpshell.call_args.args[0])

    def test_aggregate_aliases_purge(self):
        """test creation of a some aliases with purge"""
        args = dict(
            purge_aliases=True,
            purge_rules=False,
            ignored_aliases=["port_http"],
            aggregated_aliases=[
                dict(name="one_host", type="host", address="10.9.8.7"),
                dict(name="another_host", type="host", address="10.9.8.6"),
                dict(name="one_server", type="host", address="192.168.1.165", descr="", detail=""),
                dict(name="port_ssh", type="port", address="2222"),
            ],
        )
        with set_module_args(args):
            result = self.execute_module(changed=True)
            result_aliases = []
            result_aliases.append("create alias 'one_host', type='host', address='10.9.8.7'")
            result_aliases.append("create alias 'another_host', type='host', address='10.9.8.6'")
            result_aliases.append("update alias 'port_ssh' set address='2222'")
            result_aliases.append("delete alias 'port_dns'")

            self.assertEqual(result["result_aliases"], result_aliases)
            self.assert_find_alias("one_host")
            self.assert_find_alias("another_host")
            self.assert_find_alias("one_server")
            self.assert_find_alias("port_ssh")
            self.assert_find_alias("port_http")
            self.assert_not_find_alias("port_dns")

    def test_aggregate_purge_rejects_alias_in_use(self):
        """test that an alias purge fails when a firewall rule still uses the alias"""
        with set_module_args(dict(aggregated_aliases=[], purge_aliases=True, ignored_aliases=["port_ssh"])):
            self.execute_module(failed=True, msg="Alias 'port_http' is in use by filter/rule 'any2any_http' (destination/port).")
            self.assertFalse(self.load_xml_result())

    def test_aggregate_removes_alias_with_its_references(self):
        """test removal of an alias while deleting or updating the rules that use it"""
        args = dict(
            aggregated_aliases=[dict(name="port_http", state="absent")],
            aggregated_rules=[
                dict(name="any2any_http", state="absent", interface="lan"),
                dict(name="any2any_http", source="any", destination="any", destination_port="8080", interface="vpn", protocol="tcp"),
            ],
        )
        with set_module_args(args):
            self.execute_module(changed=True)
            self.assert_not_find_alias("port_http")
            self.assert_not_find_rule("any2any_http", "lan")
            self.assert_find_rule("any2any_http", "opt1")

    def test_aggregate_rules(self):
        """test creation of a some rules"""
        args = dict(
            purge_rules=False,
            aggregated_rules=[
                dict(name="one_rule", source="any", destination="any", interface="lan", protocol="tcp", max_src_conn=20),
                dict(name="any2any_ssh", source="any", destination="any:2222", interface="lan", protocol="tcp"),
                dict(name="any2any_http", source="any", destination="any:8080", interface="vpn", protocol="tcp"),
                dict(name="any2any_ssh", state="absent", interface="vpn"),
            ],
        )
        with set_module_args(args):
            self.execute_module(changed=True)
            rule = self.assert_find_rule("one_rule", "lan")
            self.assert_xml_elt_equal(rule, "max-src-conn", "20")
            self.assert_find_rule("any2any_ssh", "lan")
            self.assert_find_rule("any2any_http", "lan")
            self.assert_find_rule("any2any_https", "lan")
            self.assert_not_find_rule("any2any_ssh", "opt1")
            self.assert_find_rule("any2any_http", "opt1")
            self.assert_find_rule("any2any_https", "opt1")

    @patch("ansible_collections.pfsensible.core.plugins.module_utils.rule.time.time", return_value=1600000000)
    def test_aggregate_rules_unique_trackers(self, _mock_time):
        """test rules created in the same second get different trackers"""
        names = ["first", "second", "third"]
        args = dict(aggregated_rules=[dict(name=name, source="any", destination="any", interface="lan") for name in names])
        with set_module_args(args):
            self.execute_module(changed=True)
        trackers = [self.assert_find_rule(name, "lan").findtext("tracker") for name in names]
        self.assertEqual(trackers, ["1600000000", "1600000001", "1600000002"])

    @patch("ansible_collections.pfsensible.core.plugins.module_utils.rule.time.time", return_value=1600000000)
    def test_aggregate_rules_tracker_gap(self, _mock_time):
        """An automatic allocation can reuse an ID freed behind the search position."""
        rule = dict(source="any", destination="any", interface="lan")
        args = dict(
            aggregated_rules=[
                dict(rule, name="first"),
                dict(rule, name="second"),
                dict(rule, name="third"),
                dict(name="second", interface="lan", state="absent"),
                dict(rule, name="replacement"),
            ]
        )
        with set_module_args(args):
            self.execute_module(changed=True)
        self.assertEqual(self.assert_find_rule("third", "lan").findtext("tracker"), "1600000002")
        self.assertEqual(self.assert_find_rule("replacement", "lan").findtext("tracker"), "1600000001")

    @patch("ansible_collections.pfsensible.core.plugins.module_utils.rule.time.time", return_value=1600000000)
    def test_aggregate_rules_padded_tracker(self, _mock_time):
        """Preserve an explicit leading zero and skip its numeric value on collision."""
        rule = dict(source="any", destination="any", interface="lan")
        args = dict(
            aggregated_rules=[
                dict(rule, name="first"),
                dict(rule, name="padded", tracker="01600000001"),
                dict(rule, name="third"),
            ]
        )
        with set_module_args(args):
            self.execute_module(changed=True)
        self.assertEqual(self.assert_find_rule("padded", "lan").findtext("tracker"), "01600000001")
        self.assertEqual(self.assert_find_rule("third", "lan").findtext("tracker"), "1600000002")

    def test_aggregate_rules_shared_tracker(self):
        """Deleting one of several existing owners must leave the tracker in use."""
        args = dict(
            aggregated_rules=[
                dict(name="first", source="any", destination="any", interface="lan", tracker="1600000000"),
                dict(name="any2any_http", interface="lan", state="absent"),
                dict(name="second", source="any", destination="any", interface="lan", tracker="1545574416"),
            ]
        )
        with set_module_args(args):
            self.execute_module(failed=True, msg="tracker 1545574416 is not unique")

    def test_aggregate_rules_duplicate_tracker(self):
        """test two new rules with the same tracker"""
        args = dict(
            aggregated_rules=[
                dict(name="first", source="any", destination="any", interface="lan", tracker="1600000000"),
                dict(name="second", source="any", destination="any", interface="lan", tracker="1600000000"),
            ]
        )
        with set_module_args(args):
            self.execute_module(failed=True, msg="tracker 1600000000 is not unique")

    def test_aggregate_rules_reuse_deleted_tracker(self):
        """test a rule can take the tracker of a rule deleted before it"""
        args = dict(
            aggregated_rules=[
                dict(name="first", source="any", destination="any", interface="lan", tracker="1600000000"),
                dict(name="first", interface="lan", state="absent"),
                dict(name="second", source="any", destination="any", interface="lan", tracker="1600000000"),
            ]
        )
        with set_module_args(args):
            self.execute_module(changed=True)
        self.assert_not_find_rule("first", "lan")
        self.assertEqual(self.assert_find_rule("second", "lan").findtext("tracker"), "1600000000")

    def test_aggregate_rules_reuse_existing_tracker(self):
        """Changing an existing rule's tracker frees its original ID in the same run."""
        args = dict(
            aggregated_rules=[
                dict(name="any2any_ssh", source="any", destination="any:port_ssh", interface="lan", protocol="tcp", tracker="1600000000"),
                dict(name="replacement", source="any", destination="any", interface="lan", tracker="1545574417"),
            ]
        )
        with set_module_args(args):
            self.execute_module(changed=True)
        self.assertEqual(self.assert_find_rule("any2any_ssh", "lan").findtext("tracker"), "1600000000")
        self.assertEqual(self.assert_find_rule("replacement", "lan").findtext("tracker"), "1545574417")

    def test_aggregate_rules_reuse_changed_tracker(self):
        """test a rule can take the tracker another rule had before"""
        args = dict(
            aggregated_rules=[
                dict(name="first", source="any", destination="any", interface="lan", tracker="1600000000"),
                dict(name="first", source="any", destination="any", interface="lan", tracker="1600000005"),
                dict(name="second", source="any", destination="any", interface="lan", tracker="1600000000"),
            ]
        )
        with set_module_args(args):
            self.execute_module(changed=True)
        self.assertEqual(self.assert_find_rule("first", "lan").findtext("tracker"), "1600000005")
        self.assertEqual(self.assert_find_rule("second", "lan").findtext("tracker"), "1600000000")

    def test_aggregate_floating_interface_list(self):
        args = dict(
            interface_filter="floating",
            aggregated_rules=[
                dict(name="multiple interfaces", source="any", destination="any", interface=["lan", "unavailable", "vpn"], floating=True, direction="any"),
            ],
        )
        with set_module_args(args):
            self.execute_module(changed=True)
        self.assert_find_rule("multiple interfaces", "lan,opt1")

    def test_aggregate_rules_purge(self):
        """test creation of a some rules with purge"""
        args = dict(
            purge_rules=True,
            aggregated_rules=[
                dict(name="one_rule", source="any", destination="any", interface="lan"),
                dict(name="any2any_ssh", source="any", destination="any:2222", interface="lan", protocol="tcp"),
                dict(name="any2any_http", source="any", destination="any:8080", interface="vpn", protocol="tcp"),
                dict(name="any2any_ssh", state="absent", interface="vpn"),
            ],
        )
        with set_module_args(args):
            self.execute_module(changed=True)
            self.assert_find_rule("one_rule", "lan")
            self.assert_find_rule("any2any_ssh", "lan")
            self.assert_not_find_rule("any2any_http", "lan")
            self.assert_not_find_rule("any2any_https", "lan")
            self.assert_not_find_rule("any2any_ssh", "opt1")
            self.assert_find_rule("any2any_http", "opt1")
            self.assert_not_find_rule("any2any_https", "opt1")

    def test_aggregate_rules_purge_unnamed_on_selected_interface(self):
        self.load_fixtures()
        tree = ET.parse(self.tmp_file)
        for rule in tree.findall("filter/rule[descr='any2any_https']"):
            rule.remove(rule.find("descr"))
        tree.write(self.tmp_file, encoding="utf-8", short_empty_elements=False)

        args = dict(interface_filter="lan", purge_rules=True, aggregated_rules=[])
        with set_module_args(dict(args, _ansible_check_mode=True)):
            preview = self.changed(True)
        self.assertFalse(self.load_xml_result())
        self.phpshell.assert_not_called()

        with set_module_args(args):
            result = self.changed(True)
        self.assertEqual(result["result_rules"], preview["result_rules"])
        self.assertTrue(self.load_xml_result())
        self.assertEqual(self.xml_result.findall("filter/rule[interface='lan']"), [])
        self.assertEqual(
            [rule.findtext("descr") for rule in self.xml_result.findall("filter/rule[interface='opt1']")],
            ["any2any_ssh", "any2any_http", None],
        )

        self.phpshell.reset_mock()
        with set_module_args(args):
            self.assertEqual(self.changed(False)["result_rules"], [])
        self.phpshell.assert_not_called()

    def load_floating_rules(self, rules):
        self.load_fixtures()
        tree = ET.parse(self.tmp_file)
        filter_elt = tree.find("filter")
        for interface, name in rules:
            rule = ET.SubElement(filter_elt, "rule")
            ET.SubElement(rule, "interface").text = interface
            ET.SubElement(rule, "floating").text = "yes"
            ET.SubElement(rule, "type").text = "pass"
            for field in ("source", "destination"):
                ET.SubElement(ET.SubElement(rule, field), "any")
            if name is not None:
                ET.SubElement(rule, "descr").text = name
        tree.write(self.tmp_file, encoding="utf-8", short_empty_elements=False)

    def test_aggregate_scoped_floating_purge(self):
        self.load_floating_rules(
            [
                ("wan", "obsolete"),
                ("opt1", "keep"),
                ("lan", "keep"),
                ("lan", "obsolete"),
                ("lan", None),
                ("lan", "ignored"),
                ("lan,opt1", "shared"),
                ("lan,missing", "partially unavailable"),
            ]
        )
        args = dict(
            interface_filter="FLOATING:LAN floating:vpn",
            purge_rules=True,
            ignored_rules=["ignored"],
            aggregated_rules=[
                dict(name="keep", floating=True, interface=["lan"]),
                dict(name="obsolete", floating=True, interface="wan", state="absent"),
                dict(name="shared", floating=True, interface=["lan", "vpn"], state="absent"),
            ],
        )
        with set_module_args(dict(args, _ansible_check_mode=True)):
            preview = self.changed(True)
            self.assertFalse(self.load_xml_result())
            self.phpshell.assert_not_called()

        with set_module_args(args):
            result = self.changed(True)
        self.assertEqual(result["result_rules"], preview["result_rules"])
        self.assertTrue(self.load_xml_result())
        self.assertEqual(
            [(rule.findtext("interface"), rule.findtext("descr")) for rule in self.xml_result.findall("filter/rule[floating]")],
            [("wan", "obsolete"), ("lan", "keep"), ("lan", "ignored"), ("lan,opt1", "shared"), ("lan,missing", "partially unavailable")],
        )
        self.assert_find_rule("any2any_ssh", "lan")
        self.phpshell.reset_mock()
        with set_module_args(args):
            self.assertEqual(self.changed(False)["result_rules"], [])
        self.phpshell.assert_not_called()

    def test_aggregate_scoped_floating_order(self):
        self.load_floating_rules([("wan", "anchor"), ("wan", "target"), ("lan", "target"), ("lan", "anchor")])
        args = dict(
            _ansible_diff=True,
            interface_filter="floating:lan",
            aggregated_rules=[
                dict(name="target", floating=True, interface="lan", action="block", after="anchor"),
                dict(name="new rule", floating=True, interface="lan", source="any", destination="any", direction="any", before="anchor"),
            ],
        )
        with set_module_args(args):
            result = self.changed(True)
        before, after = result["diff"]["before"]["rules"], result["diff"]["after"]["rules"]
        self.assertEqual([rule["descr"] for rule in before if "floating" in rule], ["anchor", "target", "target", "anchor"])
        self.assertEqual([rule["descr"] for rule in after if "floating" in rule], ["anchor", "target", "new rule", "anchor", "target"])
        self.assertTrue(self.load_xml_result())
        self.assertEqual(
            [(rule.findtext("interface"), rule.findtext("descr"), rule.findtext("type")) for rule in self.xml_result.findall("filter/rule[floating]")],
            [("wan", "anchor", "pass"), ("wan", "target", "pass"), ("lan", "new rule", "pass"), ("lan", "anchor", "pass"), ("lan", "target", "block")],
        )
        with set_module_args(args):
            result = self.changed(False)
        self.assertEqual(result["result_rules"], [])
        self.assertNotIn("diff", result)

    def test_aggregate_scoped_floating_delete(self):
        self.load_floating_rules([("wan", "obsolete"), ("lan", "obsolete")])
        args = dict(
            interface_filter="floating:lan",
            aggregated_rules=[dict(name="obsolete", floating=True, interface="lan", state="absent")],
        )
        with set_module_args(args):
            self.changed(True)
        self.assert_find_rule("obsolete", "wan")
        self.assert_not_find_rule("obsolete", "lan")

    def test_aggregate_floating_filter_purge_scope(self):
        for selector, purge_existing in (("floating:lan", False), ("floating:lan floating", True)):
            with self.subTest(selector=selector):
                self.xml_result = None
                self.load_floating_rules([("lan,opt1", "shared")])
                args = dict(
                    interface_filter=selector,
                    purge_rules=True,
                    aggregated_rules=[],
                    purge_rule_separators=True,
                    aggregated_rule_separators=[dict(name="new separator", floating=True)],
                )
                with set_module_args(args):
                    self.changed(True)
                self.assert_find_rule_separator("new separator", "floatingrules")
                self.assert_find_rule_separator("test_separator", "lan")
                if purge_existing:
                    self.assert_not_find_rule("shared", "lan,opt1")
                    self.assert_not_find_rule_separator("test_sep_floating", "floatingrules")
                else:
                    self.assert_find_rule("shared", "lan,opt1")
                    self.assert_find_rule_separator("test_sep_floating", "floatingrules")

    def test_aggregate_separators(self):
        """test creation of a some separators"""
        args = dict(
            purge_rule_separators=False,
            aggregated_rule_separators=[
                dict(name="one_separator", interface="lan"),
                dict(name="another_separator", interface="lan_100"),
                dict(name="another_test_separator", interface="lan", state="absent"),
                dict(name="test_separator", interface="lan", before="bottom", color="warning"),
            ],
        )
        with set_module_args(args):
            result = self.execute_module(changed=True)
            result_separators = []
            result_separators.append("create rule_separator 'one_separator' on 'lan', color='info'")
            result_separators.append("create rule_separator 'another_separator' on 'lan_100', color='info'")
            result_separators.append("delete rule_separator 'another_test_separator' on 'lan'")
            result_separators.append("update rule_separator 'test_separator' on 'lan' set color='warning', before='bottom'")

            self.assertEqual(result["result_rule_separators"], result_separators)
            self.assert_find_rule_separator("one_separator", "lan")
            self.assert_find_rule_separator("another_separator", "lan_100")
            self.assert_not_find_rule_separator("another_test_separator", "lan")
            self.assert_find_rule_separator("test_separator", "lan")

    def test_aggregate_separators_purge(self):
        """test creation of a some separators with purge"""
        args = dict(
            purge_rule_separators=True,
            aggregated_rule_separators=[
                dict(name="one_separator", interface="lan"),
                dict(name="another_separator", interface="lan_100"),
                dict(name="another_test_separator", interface="lan", state="absent"),
                dict(name="test_separator", interface="lan", before="bottom", color="warning"),
            ],
        )
        with set_module_args(args):
            result = self.execute_module(changed=True)
            result_separators = []
            result_separators.append("create rule_separator 'one_separator' on 'lan', color='info'")
            result_separators.append("create rule_separator 'another_separator' on 'lan_100', color='info'")
            result_separators.append("delete rule_separator 'another_test_separator' on 'lan'")
            result_separators.append("update rule_separator 'test_separator' on 'lan' set color='warning', before='bottom'")
            result_separators.append("delete rule_separator 'test_separator' on 'wan'")
            result_separators.append("delete rule_separator 'last_test_separator' on 'lan'")
            result_separators.append("delete rule_separator 'test_sep_floating' on 'floating'")

            self.assertEqual(result["result_rule_separators"], result_separators)
            self.assert_find_rule_separator("one_separator", "lan")
            self.assert_find_rule_separator("another_separator", "lan_100")
            self.assert_not_find_rule_separator("another_test_separator", "lan")
            self.assert_find_rule_separator("test_separator", "lan")
            self.assert_not_find_rule_separator("last_test_separator", "lan")
            self.assert_not_find_rule_separator("test_sep_floating", "floatingrules")

    def test_aggregate_nat_outbound(self):
        """test creation of some nat outbound"""
        args = dict(
            purge_nat_outbounds=True,
            aggregated_nat_outbounds=[
                dict(descr="snat 1", source="192.168.100.0/24", destination="1.1.1.0/24", interface="lan", staticnatport=True),
            ],
        )
        with set_module_args(args):
            result = self.execute_module(changed=True)
            result_nat_outbounds = []
            result_nat_outbounds.append("delete nat_outbound 'None'")
            result_nat_outbounds.append(
                "create nat_outbound 'snat 1', interface='lan', source='192.168.100.0/24', destination='1.1.1.0/24', staticnatport=True"
            )

            self.assertEqual(result["result_nat_outbounds"], result_nat_outbounds)

    def test_aggregate_vlans(self):
        """test creation of some vlans"""
        args = dict(
            purge_vlans=False,
            aggregated_vlans=[
                dict(vlan_id=100, interface="vmx0", descr="voice"),
                dict(vlan_id=1200, interface="vmx1", state="absent"),
                dict(vlan_id=101, interface="vmx1", descr="printers"),
                dict(vlan_id=102, interface="vmx2", descr="users"),
            ],
        )
        with set_module_args(args):
            result = self.execute_module(changed=True)
            result_aliases = []
            result_aliases.append("update vlan 'vmx0.100' set descr='voice'")
            result_aliases.append("delete vlan 'vmx1.1200'")
            result_aliases.append("create vlan 'vmx1.101', descr='printers', priority=''")
            result_aliases.append("create vlan 'vmx2.102', descr='users', priority=''")

            self.assertEqual(result["result_vlans"], result_aliases)
            self.assert_find_vlan("vmx0", "100")
            self.assert_not_find_vlan("vmx1", "1200")
            self.assert_find_vlan("vmx1", "101")
            self.assert_find_vlan("vmx2", "102")

            # The description of vmx0.100 is only saved.
            php = self.phpshell.call_args[0][0]
            changes = json.loads(b64decode(re.search(r'base64_decode\("([^"]+)"\)', php).group(1)))
            self.assertEqual([change.get("remove") or change["configure"]["vlanif"] for change in changes], ["vmx1.1200", "vmx1.101", "vmx2.102"])

    def test_aggregate_vlans_descr(self):
        """test that a change of the description of a vlan alone is only saved"""
        args = dict(purge_vlans=False, aggregated_vlans=[dict(vlan_id=100, interface="vmx0", descr="voice")])
        with set_module_args(args):
            result = self.execute_module(changed=True)
            self.assertEqual(result["result_vlans"], ["update vlan 'vmx0.100' set descr='voice'"])
            self.assert_find_vlan("vmx0", "100")
            self.phpshell.assert_not_called()

    def test_aggregate_vlans_with_purge(self):
        """test creation of some vlans with purge"""
        args = dict(
            purge_vlans=True,
            aggregated_vlans=[
                dict(vlan_id=1100, interface="vmx1"),
                dict(vlan_id=1200, interface="vmx1", state="absent"),
                dict(vlan_id=101, interface="vmx1", descr="printers"),
                dict(vlan_id=102, interface="vmx2", descr="users"),
            ],
        )
        with set_module_args(args):
            result = self.execute_module(changed=True)
            result_aliases = []
            result_aliases.append("delete vlan 'vmx1.1200'")
            result_aliases.append("create vlan 'vmx1.101', descr='printers', priority=''")
            result_aliases.append("create vlan 'vmx2.102', descr='users', priority=''")
            result_aliases.append("delete vlan 'vmx0.100'")

            self.assertEqual(result["result_vlans"], result_aliases)
            self.assert_not_find_vlan("vmx1", "1200")
            self.assert_find_vlan("vmx1", "101")
            self.assert_find_vlan("vmx2", "102")
            self.assert_not_find_vlan("vmx0", "100")


class TestPFSenseAggregateDHCPStaticModule(TestPFSenseModule):
    module = pfsense_aggregate

    def __init__(self, *args, **kwargs):
        super(TestPFSenseAggregateDHCPStaticModule, self).__init__(*args, **kwargs)
        self.config_file = "pfsense_dhcp_static_config.xml"
        self.edit_fixture = None

    def load_fixtures(self):
        """loading data, then applying the test's edit_fixture(root) if any"""
        super(TestPFSenseAggregateDHCPStaticModule, self).load_fixtures()
        if self.edit_fixture is not None:
            tree = ET.parse(self.tmp_file)
            self.edit_fixture(tree.getroot())
            tree.write(self.tmp_file, encoding="utf-8", short_empty_elements=False)

    @staticmethod
    def add_staticmap(root, netif, **fields):
        """add a static map with fields to the DHCP server of netif, creating the server if needed"""
        dhcp_elt = root.find("dhcpd").find(netif)
        if dhcp_elt is None:
            dhcp_elt = ET.SubElement(root.find("dhcpd"), netif)
            ET.SubElement(dhcp_elt, "enable")
        staticmap_elt = ET.SubElement(dhcp_elt, "staticmap")
        for key, value in fields.items():
            ET.SubElement(staticmap_elt, key).text = value

    def find_staticmap(self, netif, name=None, mac=None):
        """return the static map on netif with cid name (and mac if given), or None"""
        self.load_xml_result()
        elt_filter = dict(cid=name) if mac is None else dict(mac=mac) if name is None else dict(cid=name, mac=mac)
        return self.find_xml_tag(self.assert_find_xml_elt(self.xml_result, "dhcpd").find(netif), elt_filter)

    def assert_dhcpd_reloaded(self):
        """test that the DHCP server was reloaded in the single update command"""
        self.phpshell.assert_called_once()
        self.assertIn("services_dhcpd_configure()", self.phpshell.call_args[0][0])

    def test_aggregate_dhcp_statics(self):
        """test creation of static maps on several interfaces in one call"""
        args = dict(
            aggregated_dhcp_statics=[
                dict(name="test_entry", macaddr="ab:ab:ab:ab:ab:ac", ipaddr="10.0.0.101", netif="pub"),
                dict(name="other_entry", macaddr="ab:ab:ab:ab:ab:ad", ipaddr="10.10.0.101", netif="opt2"),
            ]
        )
        with set_module_args(args):
            result = self.execute_module(changed=True)
            self.assertEqual(
                result["result_dhcp_statics"],
                [
                    "create dhcp_static 'test_entry', macaddr='ab:ab:ab:ab:ab:ac', ipaddr='10.0.0.101'",
                    "create dhcp_static 'other_entry', macaddr='ab:ab:ab:ab:ab:ad', ipaddr='10.10.0.101'",
                ],
            )
            self.assertIsNotNone(self.find_staticmap("opt1", "test_entry"))
            self.assertIsNotNone(self.find_staticmap("opt2", "other_entry"))
            self.assertIsNotNone(self.find_staticmap("opt1", "dhcphostid"))
            self.assert_dhcpd_reloaded()

    def test_aggregate_dhcp_statics_update(self):
        """test update of an existing static map"""
        args = dict(
            aggregated_dhcp_statics=[
                dict(name="dhcphostid", macaddr="ab:ab:ab:ab:ab:ab", ipaddr="10.0.0.110", hostname="dhcphostname", netif="opt1"),
            ]
        )
        with set_module_args(args):
            result = self.execute_module(changed=True)
            self.assertEqual(result["result_dhcp_statics"], ["update dhcp_static 'dhcphostid' set ipaddr='10.0.0.110'"])
            self.assertEqual(self.find_staticmap("opt1", "dhcphostid").findtext("ipaddr"), "10.0.0.110")
            self.assert_dhcpd_reloaded()

    def test_aggregate_dhcp_statics_delete(self):
        """test deletion of a static map"""
        args = dict(aggregated_dhcp_statics=[dict(name="dhcphostid", netif="opt1", state="absent")])
        with set_module_args(args):
            result = self.execute_module(changed=True)
            self.assertEqual(result["result_dhcp_statics"], ["delete dhcp_static 'dhcphostid' on 'opt1'"])
            self.assertIsNone(self.find_staticmap("opt1", "dhcphostid"))
            self.assert_dhcpd_reloaded()

    def test_aggregate_dhcp_statics_unchanged(self):
        """test that an existing static map declared as is reports no change"""
        args = dict(
            aggregated_dhcp_statics=[
                dict(name="dhcphostid", macaddr="ab:ab:ab:ab:ab:ab", ipaddr="10.0.0.100", hostname="dhcphostname", netif="opt1"),
            ]
        )
        with set_module_args(args):
            result = self.execute_module(changed=False)
            self.assertEqual(result["result_dhcp_statics"], [])
            self.assertFalse(self.load_xml_result())
            self.phpshell.assert_not_called()

    def test_aggregate_dhcp_statics_algorithm_stored_empty(self):
        """a static map whose ddnsdomainkeyalgorithm is stored empty or missing, as the web GUI saves it with Kea, reports
        no change when it is declared as is (#273)"""
        args = dict(
            aggregated_dhcp_statics=[
                dict(name="dhcphostid", macaddr="ab:ab:ab:ab:ab:ab", ipaddr="10.0.0.100", hostname="dhcphostname", netif="opt1"),
            ]
        )

        def edit(root, value):
            mapping = root.find("dhcpd/opt1/staticmap[cid='dhcphostid']")
            if value is None:
                mapping.remove(mapping.find("ddnsdomainkeyalgorithm"))
            else:
                mapping.find("ddnsdomainkeyalgorithm").text = value

        for stored in ("", None):
            with self.subTest(stored=stored), set_module_args(args):
                self.edit_fixture = lambda root, stored=stored: edit(root, stored)
                self.phpshell.reset_mock()
                result = self.execute_module(changed=False)
                self.assertEqual(result["result_dhcp_statics"], [])
                self.phpshell.assert_not_called()

    def test_aggregate_dhcp_statics_checkmode(self):
        """test creation of a static map with check_mode"""
        args = dict(
            aggregated_dhcp_statics=[dict(name="test_entry", macaddr="ab:ab:ab:ab:ab:ac", ipaddr="10.0.0.101", netif="opt1")],
            _ansible_check_mode=True,
        )
        with set_module_args(args):
            result = self.execute_module(changed=True)
            self.assertEqual(result["result_dhcp_statics"], ["create dhcp_static 'test_entry', macaddr='ab:ab:ab:ab:ab:ac', ipaddr='10.0.0.101'"])
            self.assertFalse(self.load_xml_result())
            self.phpshell.assert_not_called()

    def test_aggregate_dhcp_statics_purge(self):
        """test that purge deletes the static maps not declared"""
        stored_key = "stored-ddns-key"

        def edit(root):
            root.find("dhcpd/opt1/staticmap/ddnsdomainkey").text = stored_key

        self.edit_fixture = edit
        args = dict(
            _ansible_diff=True,
            purge_dhcp_statics=True,
            aggregated_dhcp_statics=[dict(name="other_entry", macaddr="ab:ab:ab:ab:ab:ad", ipaddr="10.10.0.101", netif="opt2")],
        )
        with set_module_args(args):
            result = self.execute_module(changed=True)
            self.assertEqual(
                result["result_dhcp_statics"],
                [
                    "create dhcp_static 'other_entry', macaddr='ab:ab:ab:ab:ab:ad', ipaddr='10.10.0.101'",
                    "delete dhcp_static 'dhcphostid' on 'opt1'",
                ],
            )
            before = result["diff"]["before"]["dhcp_statics"]
            after = result["diff"]["after"]["dhcp_statics"]
            self.assertEqual(before["opt1"][0]["cid"], "dhcphostid")
            self.assertEqual(before["opt1"][0]["ddnsdomainkey"], "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER (1)")
            self.assertNotIn(stored_key, json.dumps(result["diff"]))
            self.assertNotIn("opt1", after)
            self.assertEqual(after["opt2"][0]["cid"], "other_entry")
            self.assertIsNone(self.find_staticmap("opt1", "dhcphostid"))
            self.assertIsNotNone(self.find_staticmap("opt2", "other_entry"))

    def test_aggregate_dhcp_statics_purge_two_on_same_netif(self):
        """test that purge keeps every declared static map of an interface"""
        args = dict(
            purge_dhcp_statics=True,
            aggregated_dhcp_statics=[
                dict(name="first", macaddr="ab:ab:ab:ab:ab:01", ipaddr="10.0.0.101", netif="opt1"),
                dict(name="second", macaddr="ab:ab:ab:ab:ab:02", ipaddr="10.0.0.102", netif="opt1"),
            ],
        )
        with set_module_args(args):
            result = self.execute_module(changed=True)
            self.assertEqual(
                result["result_dhcp_statics"],
                [
                    "create dhcp_static 'first', macaddr='ab:ab:ab:ab:ab:01', ipaddr='10.0.0.101'",
                    "create dhcp_static 'second', macaddr='ab:ab:ab:ab:ab:02', ipaddr='10.0.0.102'",
                    "delete dhcp_static 'dhcphostid' on 'opt1'",
                ],
            )
            self.assertIsNotNone(self.find_staticmap("opt1", "first"))
            self.assertIsNotNone(self.find_staticmap("opt1", "second"))

    def test_aggregate_dhcp_statics_purge_converged(self):
        """test that purge over an already converged list reports no change"""
        args = dict(
            purge_dhcp_statics=True,
            aggregated_dhcp_statics=[
                dict(name="dhcphostid", macaddr="ab:ab:ab:ab:ab:ab", ipaddr="10.0.0.100", hostname="dhcphostname", netif="opt1"),
            ],
        )
        with set_module_args(args):
            result = self.execute_module(changed=False)
            self.assertEqual(result["result_dhcp_statics"], [])
            self.phpshell.assert_not_called()

    def test_aggregate_dhcp_statics_purge_absent(self):
        """test that an absent item combined with purge is deleted once"""
        args = dict(
            purge_dhcp_statics=True,
            aggregated_dhcp_statics=[
                dict(name="dhcphostid", netif="opt1", state="absent"),
                dict(name="other_entry", macaddr="ab:ab:ab:ab:ab:ad", ipaddr="10.10.0.101", netif="opt2"),
            ],
        )
        with set_module_args(args):
            result = self.execute_module(changed=True)
            self.assertEqual(
                result["result_dhcp_statics"],
                [
                    "delete dhcp_static 'dhcphostid' on 'opt1'",
                    "create dhcp_static 'other_entry', macaddr='ab:ab:ab:ab:ab:ad', ipaddr='10.10.0.101'",
                ],
            )
            self.assertIsNone(self.find_staticmap("opt1", "dhcphostid"))

    @staticmethod
    def enable_kea_early_dns_registration(root):
        """the Kea backend, with the early DNS registration of the static maps enabled globally"""
        ET.SubElement(root, "dhcpbackend").text = "kea"
        ET.SubElement(ET.SubElement(root, "kea"), "earlydnsreg")

    def test_aggregate_dhcp_statics_dns_apply(self):
        """test that the DNS Resolver is reconfigured when a static map registered early changes, and only then"""
        self.edit_fixture = self.enable_kea_early_dns_registration
        registered = dict(name="dhcphostid", macaddr="ab:ab:ab:ab:ab:ab", ipaddr="10.0.0.100", hostname="dhcphostname", netif="opt1")
        printer = dict(name="printer", macaddr="ab:ab:ab:ab:ab:ac", ipaddr="10.10.0.101", netif="opt2")
        for items, dns in (
            ([printer], False),
            ([dict(printer, hostname="printer")], True),
            # The new mapping is not compared with the previous state of the updated one
            ([dict(registered, descr="updated"), printer], False),
        ):
            with self.subTest(items=items):
                self.phpshell.reset_mock()
                self.xml_result = None
                with set_module_args(dict(aggregated_dhcp_statics=items)):
                    self.execute_module(changed=True)
                self.assert_dhcpd_reloaded()
                self.assertEqual("services_unbound_configure()" in self.phpshell.call_args[0][0], dns)

    def test_aggregate_dhcp_statics_purge_dns_apply(self):
        """test that purging a static map registered early reconfigures the DNS Resolver"""
        self.edit_fixture = self.enable_kea_early_dns_registration
        other = dict(name="other_entry", macaddr="ab:ab:ab:ab:ab:ad", ipaddr="10.10.0.101", netif="opt2")
        args = dict(purge_dhcp_statics=True, aggregated_dhcp_statics=[other])
        with set_module_args(args):
            result = self.execute_module(changed=True)
        self.assertIn("delete dhcp_static 'dhcphostid' on 'opt1'", result["result_dhcp_statics"])
        self.assert_dhcpd_reloaded()
        self.assertIn("services_unbound_configure()", self.phpshell.call_args[0][0])

    def test_aggregate_dhcp_statics_purge_mac_only(self):
        """test that purge deletes a static map without client identifier, naming it by its MAC"""
        self.edit_fixture = lambda root: self.add_staticmap(root, "opt2", mac="ab:ab:ab:ab:ab:ae", ipaddr="10.10.0.102")
        args = dict(
            purge_dhcp_statics=True,
            aggregated_dhcp_statics=[
                dict(name="dhcphostid", macaddr="ab:ab:ab:ab:ab:ab", ipaddr="10.0.0.100", hostname="dhcphostname", netif="opt1"),
            ],
        )
        with set_module_args(args):
            result = self.execute_module(changed=True)
            self.assertEqual(result["result_dhcp_statics"], ["delete dhcp_static 'ab:ab:ab:ab:ab:ae' on 'opt2'"])
            self.assertIsNone(self.find_staticmap("opt2", mac="ab:ab:ab:ab:ab:ae"))
            self.assert_dhcpd_reloaded()

    def test_aggregate_dhcp_statics_purge_disabled_server(self):
        """test that purge leaves the static maps of a disabled DHCP server alone"""
        self.edit_fixture = lambda root: self.add_staticmap(root, "lan", cid="lan_entry", mac="ab:ab:ab:ab:ab:af", ipaddr="192.168.1.10")
        args = dict(purge_dhcp_statics=True, aggregated_dhcp_statics=[])
        with set_module_args(args):
            result = self.execute_module(changed=True)
            self.assertEqual(result["result_dhcp_statics"], ["delete dhcp_static 'dhcphostid' on 'opt1'"])
            self.assertIsNotNone(self.find_staticmap("lan", "lan_entry"))

    def test_aggregate_dhcp_statics_purge_unmanaged_server(self):
        """test that purge skips enabled DHCP servers on missing or unaddressed interfaces"""

        def edit(root):
            self.add_staticmap(root, "opt9", cid="stale_entry", mac="ab:ab:ab:ab:ab:b0")
            self.add_staticmap(root, "opt5", cid="dhcp_wan_entry", mac="ab:ab:ab:ab:ab:b1")

        self.edit_fixture = edit
        args = dict(purge_dhcp_statics=True, aggregated_dhcp_statics=[])
        with set_module_args(args):
            result = self.execute_module(changed=True)
            self.assertEqual(result["result_dhcp_statics"], ["delete dhcp_static 'dhcphostid' on 'opt1'"])
            self.assertIsNotNone(self.find_staticmap("opt9", "stale_entry"))
            self.assertIsNotNone(self.find_staticmap("opt5", "dhcp_wan_entry"))

    def test_aggregate_dhcp_statics_purge_no_dhcpd(self):
        """test that purge without any DHCP server configuration does nothing"""
        self.edit_fixture = lambda root: root.remove(root.find("dhcpd"))
        args = dict(purge_dhcp_statics=True, aggregated_dhcp_statics=[])
        with set_module_args(args):
            result = self.execute_module(changed=False)
            self.assertEqual(result["result_dhcp_statics"], [])

    def test_aggregate_dhcp_statics_purge_display_name_collision(self):
        """test that purge deletes the undeclared static map when an interface description matches another interface name"""

        def edit(root):
            root.find("interfaces/opt2/descr").text = "OPT1"
            self.add_staticmap(root, "opt1", cid="dup", mac="ab:ab:ab:ab:ab:b2", ipaddr="10.0.0.102")
            self.add_staticmap(root, "opt2", cid="dup", mac="ab:ab:ab:ab:ab:b2", ipaddr="10.10.0.102")

        self.edit_fixture = edit
        args = dict(
            purge_dhcp_statics=True,
            aggregated_dhcp_statics=[
                dict(name="dup", macaddr="ab:ab:ab:ab:ab:b2", ipaddr="10.10.0.102", netif="opt2"),
            ],
        )
        with set_module_args(args):
            result = self.execute_module(changed=True)
            self.assertIn("delete dhcp_static 'dup' on 'opt1'", result["result_dhcp_statics"])
            self.assertIsNone(self.find_staticmap("opt1", "dup"))
            self.assertIsNone(self.find_staticmap("opt1", "dhcphostid"))
            self.assertIsNotNone(self.find_staticmap("opt2", "dup"))
