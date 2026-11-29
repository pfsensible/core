# Copyright: (c) 2026, Romain Tiennot
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from base64 import b64encode
import unittest

from ansible_collections.pfsensible.core.plugins.module_utils.dhcp_common import (
    decode_custom_kea_config,
    dns_registration,
    early_dns_entries,
    early_dns_entry,
    encode_custom_kea_config,
    fvalue_numberoptions,
    numberoptions_to_obj,
)

MAPPING = dict(hostname="printer", ipaddr="192.168.1.10")


def b64(text):
    return b64encode(text.encode()).decode()


class TestDHCPCommon(unittest.TestCase):
    def test_early_dns_entry_policies(self):
        """the most specific policy that is not default wins, as in kea_earlydnsreg_enabled()"""
        entry = ("printer", "example.org", "192.168.1.10")
        for globally, server, mapping, expected in (
            (True, None, None, entry),
            (False, None, None, None),
            (False, "enable", None, entry),
            (False, "enable", "default", entry),
            (False, "enable", "", entry),
            (True, "disable", None, None),
            (True, "disable", "enable", entry),
            (False, "enable", "disable", None),
            (True, "", "unknown", entry),
        ):
            with self.subTest(globally=globally, server=server, mapping=mapping):
                kea = dict(earlydnsreg="") if globally else {}
                server_conf = dict(earlydnsregpolicy=server) if server is not None else {}
                mapping_conf = dict(MAPPING, earlydnsregpolicy=mapping) if mapping is not None else dict(MAPPING)
                self.assertEqual(early_dns_entry(kea, server_conf, mapping_conf, "example.org"), expected)

    def test_early_dns_entry_needs_hostname_and_address(self):
        """as in PHP, an empty or "0" hostname or address registers nothing"""
        kea = dict(earlydnsreg="")
        for mapping in (dict(hostname="printer"), dict(ipaddr="192.168.1.10"), dict(MAPPING, hostname="0"), dict(MAPPING, ipaddr=""), None, {}):
            with self.subTest(mapping=mapping):
                self.assertIsNone(early_dns_entry(kea, {}, mapping, "example.org"))

    def test_early_dns_entry_domain(self):
        """the domain of the mapping, else of the server, else the fallback, trimmed"""
        kea = dict(earlydnsreg="")
        self.assertEqual(early_dns_entry(kea, {}, dict(MAPPING, hostname=" printer "), "example.org"), ("printer", "example.org", "192.168.1.10"))
        self.assertEqual(early_dns_entry(kea, dict(domain="lan.example.org"), MAPPING, "example.org")[1], "lan.example.org")
        self.assertEqual(early_dns_entry(kea, dict(domain="lan.example.org"), dict(MAPPING, domain=" pc.example.org "), "example.org")[1], "pc.example.org")
        self.assertEqual(early_dns_entry(kea, dict(domain="0"), dict(MAPPING, domain=""), "example.org")[1], "example.org")

    def test_early_dns_entries(self):
        """one static mapping is a dict, several are a list"""
        kea = dict(earlydnsreg="")
        other = dict(hostname="scanner", ipaddr="192.168.1.11")
        self.assertEqual(early_dns_entries(kea, dict(staticmap=MAPPING), "example.org"), [("printer", "example.org", "192.168.1.10")])
        self.assertEqual(len(early_dns_entries(kea, dict(staticmap=[MAPPING, other, dict(mac="02:00:00:00:00:01")]), "example.org")), 2)
        self.assertEqual(early_dns_entries(kea, {}, "example.org"), [])
        self.assertEqual(early_dns_entries(kea, None, "example.org"), [])

    def test_dns_registration(self):
        """kea_dnsreg_enabled_ids(): enable, or default with the global setting"""
        for globally, policy, expected in (
            (True, None, True),
            (True, "", True),
            (True, "default", True),
            (False, "default", False),
            (False, "enable", True),
            (True, "disable", False),
            (True, "unknown", False),
        ):
            with self.subTest(globally=globally, policy=policy):
                kea = dict(dnsreg="") if globally else {}
                server = dict(enable="") if policy is None else dict(dnsregpolicy=policy)
                self.assertEqual(dns_registration(kea, server), expected)
        self.assertFalse(dns_registration(dict(dnsreg=""), {}))
        self.assertFalse(dns_registration(dict(dnsreg=""), None))

    def test_custom_kea_config(self):
        """the stored text is kept when it holds the wanted object"""
        self.assertEqual(decode_custom_kea_config(""), {})
        self.assertEqual(decode_custom_kea_config(None), {})
        self.assertIsNone(decode_custom_kea_config("@@"))
        self.assertIsNone(decode_custom_kea_config(b64("{not json")))
        self.assertIsNone(decode_custom_kea_config(b64encode(b"\xff\xfe").decode()))
        typed = b64('{"b": [1, 2], "a": "x"}')
        self.assertEqual(encode_custom_kea_config({"a": "x", "b": [1, 2]}, typed), typed)
        self.assertEqual(encode_custom_kea_config({"a": "x", "b": [2, 1]}, typed), b64('{\n    "a": "x",\n    "b": [\n        2,\n        1\n    ]\n}'))
        self.assertEqual(encode_custom_kea_config({}, typed), "")
        self.assertEqual(encode_custom_kea_config({"a": 1}, "@@"), b64('{\n    "a": 1\n}'))

    def test_numberoptions(self):
        """one item per option, with the value base64 encoded"""
        self.assertEqual(numberoptions_to_obj([]), "")
        self.assertEqual(numberoptions_to_obj(None), "")
        obj = numberoptions_to_obj([dict(number=66, type="text", value="tftp")])
        self.assertEqual(obj, dict(item=[dict(number="66", type="text", value=b64("tftp"))]))
        self.assertEqual(fvalue_numberoptions(obj), '[{"number": 66, "type": "text", "value": "tftp"}]')
        self.assertEqual(fvalue_numberoptions(dict(item=dict(number="x", type="text", value="@@"))), '[{"number": "x", "type": "text", "value": "@@"}]')
        self.assertEqual(fvalue_numberoptions(""), "")
