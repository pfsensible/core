# Copyright: (c) 2018, Frederic Bor <frederic.bor@wanadoo.fr>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args
from ansible_collections.pfsensible.core.plugins.modules import pfsense_nat_outbound
from ansible_collections.pfsensible.core.plugins.module_utils.nat_outbound import PFSenseNatOutboundModule
from .pfsense_module import TestPFSenseModule
from ipaddress import ip_address, ip_network, IPv4Address


class TestPFSenseNatOutboundModule(TestPFSenseModule):
    module = pfsense_nat_outbound

    def __init__(self, *args, **kwargs):
        super(TestPFSenseNatOutboundModule, self).__init__(*args, **kwargs)
        self.config_file = "pfsense_nat_outbound.xml"
        self.pfmodule = PFSenseNatOutboundModule

    @staticmethod
    def is_ipv4_address(address):
        """test if address is a valid ipv4 address"""
        try:
            addr = ip_address("{0}".format(address))
            return isinstance(addr, IPv4Address)
        except ValueError:
            pass
        return False

    @staticmethod
    def is_ipv6_network(address):
        """test if address is a valid ipv6 address or network"""
        try:
            return ip_network("{0}".format(address), strict=False).version == 6
        except ValueError:
            return False

    def parse_address(self, name, addr, field, invert=False):
        """return address parsed in dict"""
        # IPv6 addresses and networks contain colons, so they are not split into parts
        parts = [addr] if self.is_ipv6_network(addr) else addr.split(":")
        res = {}
        port = None
        if parts[0] == "NET":
            res[field] = parts[1]
            if len(parts) > 2:
                port = parts[2].replace("-", ":")
        else:
            if parts[0] == "any":
                if name == "source":
                    res[field] = "any"
                else:
                    res["any"] = None
            elif parts[0] == "(self)":
                res[field] = "(self)"
            elif parts[0] in ["lan", "vpn", "vt1", "lan_100"]:
                res[field] = self.unalias_interface(parts[0])
            else:
                res[field] = parts[0]

            if field in res and self.is_ipv4_address(res[field]) and res[field].find("/") == -1:
                res[field] += "/32"

            if len(parts) > 1:
                port = parts[1].replace("-", ":")
        if invert:
            res["not"] = None

        return (res, port)

    @staticmethod
    def reparse_network(value):
        if value == "1.2.3.4/24":
            return "1.2.3.0/24"
        elif value == "2.3.4.5/24":
            return "2.3.4.0/24"
        return value

    def check_addr(self, params, target_elt, addr, field, port, invert=False):
        """test the addresses definition"""
        (addr_dict, port_value) = self.parse_address(addr, params[addr], field, invert=invert)
        addr_elt = self.assert_find_xml_elt(target_elt, addr)
        for key, value in addr_dict.items():
            self.check_value_equal(addr_elt, key, self.reparse_network(value))
            # self.assert_xml_elt_equal(addr_elt, key, value)
        for item_elt in addr_elt:
            self.assertTrue(item_elt.tag in addr_dict)

        self.check_value_equal(target_elt, port, port_value, port == "sourceport")

    def check_target_addr(self, params, target_elt):
        """test the addresses definition"""
        if "address" not in params or params["address"] == "":
            self.assert_xml_elt_is_none_or_empty(target_elt, "target")
            self.assert_xml_elt_is_none_or_empty(target_elt, "target_subnet")
            self.assert_not_find_xml_elt(target_elt, "natport")
        elif params["address"] == "4.5.6.7:888-999":
            self.assert_xml_elt_equal(target_elt, "target", "4.5.6.7")
            self.assert_xml_elt_equal(target_elt, "target_subnet", "32")
            self.assert_xml_elt_equal(target_elt, "natport", "888:999")
        elif params["address"] == "4.5.6.7/24:888-999":
            self.assert_xml_elt_equal(target_elt, "target", "4.5.6.0")
            self.assert_xml_elt_equal(target_elt, "target_subnet", "24")
            self.assert_xml_elt_equal(target_elt, "natport", "888:999")

    @staticmethod
    def md5(value):
        if value == "acme_key":
            return "0xfdc529cc680c4e8c74efbf114ec436fb"
        return value

    def check_target_elt(self, obj, target_elt, target_idx=-1):
        """test the xml definition"""
        self.check_addr(obj, target_elt, "source", "network", "sourceport")
        self.check_addr(obj, target_elt, "destination", "network", "dstport", invert=obj.get("invert"))
        self.check_target_addr(obj, target_elt)

        self.check_param_equal_or_not_find(obj, target_elt, "disabled")
        self.check_param_equal_or_not_find(obj, target_elt, "nonat")
        self.check_param_equal_or_not_find(obj, target_elt, "staticnatport")
        self.check_param_equal_or_not_find(obj, target_elt, "nosync")
        self.check_param_equal_or_not_find(obj, target_elt, "nonat")

        self.check_value_equal(target_elt, "interface", self.unalias_interface(obj["interface"]))
        self.check_param_equal(obj, target_elt, "ipprotocol", not_find_val="inet46")
        self.check_param_equal(obj, target_elt, "protocol", not_find_val="any")
        self.check_param_equal(obj, target_elt, "poolopts")
        self.check_value_equal(target_elt, "source_hash_key", self.md5(obj.get("source_hash_key")))

        self.check_rule_idx(obj, target_idx)

    def check_rule_idx(self, params, target_idx):
        """test the xml position"""
        nat_elt = self.assert_find_xml_elt(self.xml_result, "nat")
        rules_elt = self.assert_find_xml_elt(nat_elt, "outbound")

        idx = -1
        for rule_elt in rules_elt:
            if rule_elt.tag != "rule":
                continue
            idx += 1
            descr_elt = rule_elt.find("descr")
            self.assertIsNotNone(descr_elt)
            self.assertIsNotNone(descr_elt.text)
            if descr_elt.text == params["descr"]:
                self.assertEqual(idx, target_idx)
                return
        self.fail("rule not found " + str(idx))

    def get_target_elt(self, obj, absent=False, module_result=None):
        """get the generated xml definition"""
        nat_elt = self.assert_find_xml_elt(self.xml_result, "nat")
        outbount_elt = self.assert_find_xml_elt(nat_elt, "outbound")

        for item in outbount_elt:
            descr_elt = item.find("descr")
            if descr_elt is not None and descr_elt.text == obj["descr"]:
                return item

        return None

    ##############
    # tests
    #
    def test_nat_outbound_create(self):
        """test"""
        obj = dict(descr="https-source-rewriting", interface="lan", source="any", destination="1.2.3.4:443")
        command = "create nat_outbound 'https-source-rewriting', interface='lan', source='any', destination='1.2.3.4:443'"
        self.do_module_test(obj, command=command, target_idx=3)

    def test_nat_outbound_create_aliases(self):
        """test"""
        obj = dict(descr="https-source-rewriting", interface="lan", source="srv_admin:port_ssh", destination="srv_admin:port_ssh", address="srv_admin:port_ssh")
        command = (
            "create nat_outbound 'https-source-rewriting', interface='lan', source='srv_admin:port_ssh', "
            "destination='srv_admin:port_ssh', address='srv_admin:port_ssh'"
        )
        self.do_module_test(obj, command=command, target_idx=3)

    def test_nat_outbound_create_address(self):
        """test"""
        obj = dict(descr="https-source-rewriting", interface="lan", source="any", destination="1.2.3.4:443", address="4.5.6.7:888-999")
        command = "create nat_outbound 'https-source-rewriting', interface='lan', source='any', destination='1.2.3.4:443', address='4.5.6.7/32:888-999'"
        self.do_module_test(obj, command=command, target_idx=3)

    def test_nat_outbound_create_with_vip_description(self):
        obj = dict(descr="VIP translation", interface="lan", source="Outbound VIP", destination="any", address="Outbound VIP:8000")
        with set_module_args(dict(obj, state="present")):
            result = self.execute_module(changed=True)
        after = result["diff"]["after"]
        self.assertEqual(after["source"], {"network": "10.255.2.254/32"})
        self.assertEqual(after["target"], "10.255.2.254")
        self.assertIsNone(after["target_subnet"])
        self.assertEqual(after["natport"], "8000")

    def test_nat_outbound_create_address_net(self):
        """test"""
        obj = dict(descr="https-source-rewriting", interface="lan", source="any", destination="1.2.3.4:443", address="4.5.6.7/24:888-999")
        command = "create nat_outbound 'https-source-rewriting', interface='lan', source='any', destination='1.2.3.4:443', address='4.5.6.0/24:888-999'"
        self.do_module_test(obj, command=command, target_idx=3)

    def test_nat_outbound_create_ipv6_destination_network(self):
        """an IPv6 network must not be split on its colons"""
        obj = dict(descr="IPv6 destination", interface="lan", ipprotocol="inet6", source="any", destination="2001:db8::/64")
        command = "create nat_outbound 'IPv6 destination', interface='lan', ipprotocol='inet6', source='any', destination='2001:db8::/64'"
        self.do_module_test(obj, command=command, target_idx=3)

    def test_nat_outbound_create_networks(self):
        """test"""
        obj = dict(descr="https-source-rewriting", interface="lan", source="1.2.3.4/24", destination="2.3.4.5/24:443")
        command = "create nat_outbound 'https-source-rewriting', interface='lan', source='1.2.3.4/24', destination='2.3.4.5/24:443'"
        self.do_module_test(obj, command=command, target_idx=3)

    def test_nat_outbound_ipprotocol(self):
        """test"""
        obj = dict(descr="https-source-rewriting", interface="lan", ipprotocol="inet", source="any", destination="1.2.3.4:443")
        command = "create nat_outbound 'https-source-rewriting', interface='lan', ipprotocol='inet', source='any', destination='1.2.3.4:443'"
        self.do_module_test(obj, command=command, target_idx=3)

    def test_nat_outbound_protocol(self):
        """test"""
        obj = dict(descr="https-source-rewriting", interface="lan", protocol="tcp", source="any", destination="1.2.3.4:443")
        command = "create nat_outbound 'https-source-rewriting', interface='lan', protocol='tcp', source='any', destination='1.2.3.4:443'"
        self.do_module_test(obj, command=command, target_idx=3)

    def test_nat_outbound_create_networks_invert(self):
        """test"""
        obj = dict(descr="https-source-rewriting", interface="lan", source="1.2.3.4/24", destination="2.3.4.5/24:443", invert=True)
        command = "create nat_outbound 'https-source-rewriting', interface='lan', source='1.2.3.4/24', destination='2.3.4.5/24:443', invert=True"
        self.do_module_test(obj, command=command, target_idx=3)

    def test_nat_outbound_rejects_empty_inverted_destination(self):
        obj = dict(descr="invalid", interface="lan", source="any", destination="", invert=True)
        self.do_module_test(obj, failed=True, msg="Cannot invert an empty destination.")

    def test_nat_outbound_create_interface_destination_network(self):
        """test"""
        obj = dict(descr="https-source-rewriting", interface="lan", source="1.2.3.4/24", destination="NET:lan:443")
        command = "create nat_outbound 'https-source-rewriting', interface='lan', source='1.2.3.4/24', destination='NET:lan:443'"
        self.do_module_test(obj, command=command, target_idx=3)

    def test_nat_outbound_create_interface_source_network(self):
        """test"""
        obj = dict(descr="https-source-rewriting", interface="lan", source="NET:lan", destination="2.3.4.5/24:443")
        command = "create nat_outbound 'https-source-rewriting', interface='lan', source='NET:lan', destination='2.3.4.5/24:443'"
        self.do_module_test(obj, command=command, target_idx=3)

    def test_nat_outbound_create_top(self):
        """test"""
        obj = dict(descr="https-source-rewriting", interface="lan", source="any", destination="1.2.3.4:443", after="top")
        command = "create nat_outbound 'https-source-rewriting', interface='lan', source='any', destination='1.2.3.4:443', after='top'"
        self.do_module_test(obj, command=command, target_idx=0)

    def test_nat_outbound_create_after(self):
        """test"""
        obj = dict(descr="https-source-rewriting", interface="lan", source="any", destination="1.2.3.4:443", after="one rule")
        command = "create nat_outbound 'https-source-rewriting', interface='lan', source='any', destination='1.2.3.4:443', after='one rule'"
        self.do_module_test(obj, command=command, target_idx=1)

    def test_nat_outbound_create_before(self):
        """test"""
        obj = dict(descr="https-source-rewriting", interface="lan", source="any", destination="1.2.3.4:443", before="another rule")
        command = "create nat_outbound 'https-source-rewriting', interface='lan', source='any', destination='1.2.3.4:443', before='another rule'"
        self.do_module_test(obj, command=command, target_idx=1)

    def test_nat_outbound_create_with_sourcehashkey(self):
        """test"""
        obj = dict(descr="valid", interface="lan", source="any", destination="1.2.3.4:443", source_hash_key="0x12345678901234567890123456789012")
        command = "create nat_outbound 'valid', interface='lan', source='any', destination='1.2.3.4:443', source_hash_key='0x12345678901234567890123456789012'"
        self.do_module_test(obj, command=command, target_idx=3)

    def test_nat_outbound_create_with_sourcehashkey_str(self):
        """test"""
        obj = dict(descr="valid", interface="lan", source="any", destination="1.2.3.4:443", source_hash_key="acme_key")
        command = "create nat_outbound 'valid', interface='lan', source='any', destination='1.2.3.4:443', source_hash_key='0xfdc529cc680c4e8c74efbf114ec436fb'"
        self.do_module_test(obj, command=command, target_idx=3)

    def test_nat_outbound_update_noop(self):
        """test"""
        obj = dict(descr="one rule", interface="wan", source="any", destination="any")
        self.do_module_test(obj, target_idx=0, changed=False)

    def test_nat_outbound_update_bottom(self):
        """test"""
        obj = dict(descr="one rule", interface="wan", source="any", destination="any", before="bottom")
        command = "update nat_outbound 'one rule' set before='bottom'"
        self.do_module_test(obj, command=command, target_idx=2)

    def test_nat_outbound_update_bottom_noop(self):
        """test that a rule that is already at the bottom is not changed"""
        obj = dict(descr="IPv6 peering", interface="wan", ipprotocol="inet6", source="any", destination="2001:db8:1::/64", before="bottom")
        self.do_module_test(obj, changed=False)

    def test_nat_outbound_update_top(self):
        """test"""
        obj = dict(descr="another rule", interface="wan", source="any", destination="any", after="top")
        command = "update nat_outbound 'another rule' set after='top'"
        self.do_module_test(obj, command=command, target_idx=0)

    def test_nat_outbound_update_source(self):
        """test"""
        obj = dict(descr="one rule", interface="wan", source="(self):123", destination="any")
        command = "update nat_outbound 'one rule' set source='(self):123'"
        self.do_module_test(obj, command=command, target_idx=0)

    def test_nat_outbound_update_destination(self):
        """test"""
        obj = dict(descr="one rule", interface="wan", source="any", destination="1.2.3.4:555")
        command = "update nat_outbound 'one rule' set destination='1.2.3.4/32:555'"
        self.do_module_test(obj, command=command, target_idx=0)

    def test_nat_outbound_update_interface(self):
        """test"""
        obj = dict(descr="one rule", interface="lan_100", source="any", destination="any")
        command = "update nat_outbound 'one rule' set interface='lan_100'"
        self.do_module_test(obj, command=command, target_idx=0)

    def test_nat_outbound_rejects_ipv6_network_with_ipv4_family(self):
        obj = dict(descr="IPv4 NAT", interface="wan", ipprotocol="inet", source="2001:db8::/64", destination="any")
        with set_module_args(obj):
            self.execute_module(failed=True, msg="Cannot parse address 2001:db8::/64, not inet network or alias")

    def test_nat_outbound_updates_ipv6_translation(self):
        self.load_fixtures()
        obj = dict(descr="IPv6 NAT", interface="wan", ipprotocol="inet6", source="any", destination="any", address="fd00::1")
        with set_module_args(obj):
            result = self.changed(True)
            self.assertEqual(result["diff"]["after"]["target"], "fd00::1")
            self.assertEqual(result["diff"]["after"]["target_subnet"], "128")
        with set_module_args(dict(obj, address="fd00:1::/64")):
            result = self.changed(True)
            self.assertEqual(result["diff"]["after"]["target"], "fd00:1::")
            self.assertEqual(result["diff"]["after"]["target_subnet"], "64")
            self.assertIn("address='fd00:1::/64'", result["commands"][-1])
            self.changed(False)
        with set_module_args(dict(obj, source="[fd00:2::/64]:80", destination="[2001:db8::/64]:443", address="[fd00:1::/64]:8443")):
            result = self.changed(True)
            after = result["diff"]["after"]
            self.assertEqual((after["sourceport"], after["dstport"], after["natport"]), ("80", "443", "8443"))
            self.assertIn("source='[fd00:2::/64]:80'", result["commands"][-1])
            self.assertIn("destination='[2001:db8::/64]:443'", result["commands"][-1])
            self.assertIn("address='[fd00:1::/64]:8443'", result["commands"][-1])
            self.changed(False)

    def test_nat_outbound_update_existing_ipv6_destination(self):
        obj = dict(descr="IPv6 peering", interface="wan", ipprotocol="inet6", protocol="tcp", source="any", destination="any")
        command = "update nat_outbound 'IPv6 peering' set protocol='tcp', destination='any'"
        with set_module_args(dict(obj, _ansible_check_mode=True)):
            result = self.execute_module(changed=True, commands=[command])
        self.assertEqual(result["diff"]["before"]["destination"], {"network": "2001:db8:1::/64"})
        self.assertFalse(self.load_xml_result())
        self.phpshell.assert_not_called()

        self.do_module_test(obj, command=command, target_idx=2)
        with set_module_args(obj):
            self.assertEqual(self.changed()["commands"], [])

    def test_nat_outbound_delete(self):
        """test"""
        obj = dict(descr="IPv6 peering")
        command = "delete nat_outbound 'IPv6 peering'"
        self.do_module_test(obj, command=command, delete=True)

    def test_nat_outbound_invalid_sourcehashkey_hex(self):
        """test"""
        obj = dict(descr="invalid", interface="lan", source="any", destination="1.2.3.4:443", source_hash_key="0xg2345678901234567890123456789012")
        msg = 'Incorrect format for source-hash key, "0x" must be followed by exactly 32 hexadecimal characters.'
        self.do_module_test(obj, msg=msg, failed=True)

    def test_nat_outbound_invalid_sourcehashkey_len(self):
        """test"""
        obj = dict(descr="invalid", interface="lan", source="any", destination="1.2.3.4:443", source_hash_key="0x1234567890123456789012345678901")
        msg = 'Incorrect format for source-hash key, "0x" must be followed by exactly 32 hexadecimal characters.'
        self.do_module_test(obj, msg=msg, failed=True)
