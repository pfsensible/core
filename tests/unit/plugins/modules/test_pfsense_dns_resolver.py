# Copyright: (c) 2024, David Rosado <davidrosza0@gmail.com>
# Copyright: (c) 2025, Orion Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from parameterized import parameterized

from ansible_collections.pfsensible.core.plugins.modules import pfsense_dns_resolver
from ansible_collections.pfsensible.core.plugins.modules.pfsense_dns_resolver import PFSenseDNSResolverModule
from .pfsense_module import TestPFSenseModule, load_fixture
from ansible_collections.community.internal_test_tools.tests.unit.compat.mock import patch
from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args

CERT = "\t<cert>\n\t\t<refid>{0}</refid>\n\t\t<descr>{1}</descr>\n\t\t<type>server</type>\n\t\t<crt>Y3J0</crt>\n\t\t<prv>cHJ2</prv>\n\t</cert>\n"
# pfSense allows several certificates with the same description
CERTS = CERT.format("6a1b2c3d4e5f1", "DNS over TLS") + CERT.format("6a1b2c3d4e5f2", "DNS over TLS") + CERT.format("6a1b2c3d4e5f3", "DNS over TLS single")

# The flags of the Advanced Settings page stored as an empty element when enabled
DNS_RESOLVER_FLAGS = ("dnsrecordcache", "aggressivensec", "disable_auto_added_access_control", "disable_auto_added_host_entries", "use_caps")

SMALL_CONFIG = "<pfsense><version>{version}</version><system>{system}</system><unbound><enable></enable>{unbound}</unbound></pfsense>"
NAT64_OVERRIDE = "<allow_nat64_prefix_override></allow_nat64_prefix_override>"


class TestPFSenseDNSResolverModule(TestPFSenseModule):
    module = pfsense_dns_resolver

    def __init__(self, *args, **kwargs):
        super(TestPFSenseDNSResolverModule, self).__init__(*args, **kwargs)
        self.config_file = "pfsense_dns_resolver_config_full.xml"
        self.config_xml = None
        self.pfmodule = PFSenseDNSResolverModule
        self.certs = ""

    def load_fixtures(self):
        """load the fixture, with the certificates the test adds"""
        with open(self.tmp_file, "w") as config:
            config.write(load_fixture(self.get_config_file()).replace("</pfsense>", self.certs + "</pfsense>"))

    def setUp(self):
        """mocking up"""

        super(TestPFSenseDNSResolverModule, self).setUp()

        self.mock_php = patch("ansible_collections.pfsensible.core.plugins.module_utils.pfsense.PFSenseModule.php")
        self.php = self.mock_php.start()
        self.php.return_value = {"wan": "WAN", "lan": "LAN", "_llocwan": "WAN IPv6 Link-Local", "_lloclan": "LAN IPv6 Link-Local", "lo0": "Localhost"}

    def check_target_elt(self, obj, target_elt, target_idx=-1):
        """test the xml definition"""
        self.check_param_equal(obj, target_elt, "port")
        self.check_param_bool(obj, target_elt, "enablessl")
        self.check_param_equal(obj, target_elt, "sslcert")
        self.check_param_equal(obj, target_elt, "tlsport")
        # TODO - figure out how these parameters work
        # self.check_param_equal(obj, target_elt, 'active_interface')
        # self.check_param_equal(obj, target_elt, 'outgoing_interface')
        # self.check_param_equal(obj, target_elt, 'system_domain_local_zone_type')
        self.check_param_bool(obj, target_elt, "strictout")
        self.check_param_bool(obj, target_elt, "dnssec", default=True)
        self.check_param_bool(obj, target_elt, "forwarding")
        self.check_param_bool(obj, target_elt, "forward_tls_upstream")
        self.check_param_bool(obj, target_elt, "regdhcp")
        self.check_param_bool(obj, target_elt, "regdhcpstatic")
        self.check_param_bool(obj, target_elt, "regovpnclients")
        self.check_param_equal(obj, target_elt, "custom_options")
        self.check_param_equal(obj, target_elt, "hosts")
        self.check_param_equal(obj, target_elt, "domainoverrides")
        self.check_param_bool(obj, target_elt, "hideidentity", default=True)
        self.check_param_bool(obj, target_elt, "hideversions", default=True)
        # qname-minimisation is set in the full fixture and not in the init one
        if "qname_minimisation" in obj:
            self.check_param_bool(obj, target_elt, "qname_minimisation", xml_field="qname-minimisation")
        self.check_param_bool(obj, target_elt, "qname_minimisation_strict", xml_field="qname-minimisation-strict")
        self.check_param_bool(obj, target_elt, "prefetch")
        self.check_param_bool(obj, target_elt, "prefetchkey")
        self.check_param_bool(obj, target_elt, "dnssecstripped", default=True)
        if "sock_queue_timeout" in obj:
            self.check_param_equal(obj, target_elt, "sock_queue_timeout")
        self.check_param_equal(obj, target_elt, "msgcachesize", default=4)
        self.check_param_equal(obj, target_elt, "outgoing_num_tcp", default=10)
        self.check_param_equal(obj, target_elt, "incoming_num_tcp", default=10)
        self.check_param_equal(obj, target_elt, "edns_buffer_size", default="auto")
        self.check_param_equal(obj, target_elt, "num_queries_per_thread", default=512)
        self.check_param_equal(obj, target_elt, "jostle_timeout", default=200)
        self.check_param_equal(obj, target_elt, "cache_max_ttl", default=86400)
        self.check_param_equal(obj, target_elt, "cache_min_ttl", default=0)
        if "infra_keep_probing" in obj:
            self.check_param_bool(obj, target_elt, "infra_keep_probing", value_true="enabled", value_false="disabled")
        self.check_param_equal(obj, target_elt, "infra_host_ttl", default=900)
        self.check_param_equal(obj, target_elt, "infra_cache_numhosts", default=10000)
        self.check_param_equal(obj, target_elt, "unwanted_reply_threshold", default="disabled")
        self.check_param_equal(obj, target_elt, "log_verbosity", default=1)
        for param in DNS_RESOLVER_FLAGS:
            if param in obj:
                self.check_param_bool(obj, target_elt, param)

    def load_fixtures(self):
        """write the configuration of the test, or load the fixture"""
        if self.config_xml is None:
            super(TestPFSenseDNSResolverModule, self).load_fixtures()
        else:
            with open(self.tmp_file, "w") as config:
                config.write(self.config_xml)

    def run_with_config(self, obj, unbound="", version="24.6", system="", changed=True, failed=False, msg=""):
        """run the module on a small configuration of the given version"""
        self.config_xml = SMALL_CONFIG.format(version=version, system=system, unbound=unbound)
        with set_module_args(self.args_from_var(obj)):
            return self.execute_module(changed=changed, failed=failed, msg=msg)

    def stored_unbound(self):
        """the unbound element written by the module"""
        self.assertTrue(self.load_xml_result())
        return self.xml_result.find("unbound")

    def get_target_elt(self, obj, absent=False, module_result=None):
        """get the generated xml definition"""
        return self.assert_find_xml_elt(self.xml_result, "unbound")

    ##############
    # tests
    #
    def test_dns_resolver_init(self):
        """test init of the DNS Resolver"""
        obj = dict()
        command_as_list = [
            "create dns_resolver pfsense_dns_resolver set enable=True, active_interface='all', "
            "outgoing_interface='all', custom_options=True, hideidentity=True, hideversion=True, dnssecstripped=True, "
            "system_domain_local_zone_type='transparent', "
            "msgcachesize='4', outgoing_num_tcp='10', incoming_num_tcp='10', "
            "edns_buffer_size='auto', num_queries_per_thread='512', jostle_timeout='200', "
            "cache_max_ttl='86400', cache_min_ttl='0', infra_host_ttl='900', "
            "infra_cache_numhosts='10000', unwanted_reply_threshold='disabled', "
            "log_verbosity='1'"
        ]
        command = "".join(command_as_list)
        self.config_file = "pfsense_dns_resolver_config_init.xml"
        self.do_module_test(obj, command=command)

    def test_dns_resolver_init_with_explicit_values(self):
        """Explicit values take precedence over creation defaults."""
        self.config_file = "pfsense_dns_resolver_config_init.xml"
        obj = dict(dnssec=False, outgoing_num_tcp=0)
        with set_module_args(self.args_from_var(obj)):
            result = self.execute_module(changed=True)
        self.assertNotIn("dnssec", result["diff"]["after"])
        self.assertEqual(result["diff"]["after"]["outgoing_num_tcp"], "0")
        self.assertEqual(result["diff"]["after"]["incoming_num_tcp"], "10")

    def test_dns_resolver_change(self):
        """test initialization of the DNS Resolver"""
        obj = dict(active_interface=["lan", "lo0"], outgoing_interface=["wan"])
        command_as_list = ["update dns_resolver pfsense_dns_resolver set active_interface='lan,lo0', outgoing_interface='wan'"]
        command = "".join(command_as_list)
        self.do_module_test(obj, command=command)

    def test_dns_resolver_noop(self):
        """test noop of the DNS Resolver"""
        self.config_file = "pfsense_dns_resolver_config.xml"
        self.do_module_test({}, changed=False)

    def test_dns_resolver_partial_update(self):
        """Update a flag and a tuning value while preserving package and resolver settings."""
        self.config_file = "pfsense_dns_resolver_config.xml"
        obj = dict(forwarding=False, log_verbosity=2)
        with set_module_args(self.args_from_var(obj)):
            result = self.execute_module(changed=True)
        before = result["diff"]["before"]
        self.assertEqual(before["python"], "on")
        self.assertEqual(before["python_order"], "post_validator")
        self.assertEqual(before["python_script"], "pfb_unbound.py")
        self.assertTrue(before["custom_options"])
        expected = dict(before, log_verbosity="2")
        del expected["forwarding"]
        self.assertEqual(result["diff"]["after"], expected)

    def test_dns_resolver_explicit_empty_clears_settings(self):
        """Explicit empty arguments clear options and overrides."""
        self.config_file = "pfsense_dns_resolver_config.xml"
        obj = dict(custom_options="", hosts=[], domainoverrides=[])
        with set_module_args(self.args_from_var(obj)):
            result = self.execute_module(changed=True)
        expected = dict(result["diff"]["before"], custom_options="")
        del expected["hosts"]
        del expected["domainoverrides"]
        self.assertEqual(result["diff"]["after"], expected)

    def test_dns_resolver_hosts_reorder_aliases_stay(self):
        """test that aliases stay with their parent host when hosts are reordered

        Regression test: copy_dict_to_element() pairs list items by position.
        When hosts are provided in a different order than config.xml, a host
        with no aliases could inherit stale <item> children from a host that
        previously occupied the same position.
        """
        # Use a fixture that has two hosts: "server" (with aliases) at position 0,
        # "other" (no aliases) at position 1.
        self.config_file = "pfsense_dns_resolver_config_hosts_aliases.xml"
        self.xml_result = None

        # Provide hosts reversed: other first, server second.
        obj = dict(
            hosts=[
                dict(host="other", domain="example.com", ip="10.0.0.2", descr="", aliases=[]),
                dict(
                    host="server",
                    domain="example.com",
                    ip="10.0.0.1",
                    descr="",
                    aliases=[
                        dict(host="alias1", domain="example.com", description="Alias 1"),
                        dict(host="alias2", domain="example.com", description="Alias 2"),
                    ],
                ),
            ]
        )
        # Run the module directly and inspect XML — bypass check_target_elt
        # which cannot handle complex nested hosts/aliases structures.
        with set_module_args(self.args_from_var(obj, state="present")):
            self.execute_module(changed=True)
            self.assertTrue(self.load_xml_result())

        # Verify aliases stayed with the correct host after reorder.
        # "other" must have NO alias <item> children; "server" must keep its 2.
        unbound = self.xml_result.find("unbound")
        hosts_elts = unbound.findall("hosts")
        self.assertEqual(len(hosts_elts), 2)

        for host_elt in hosts_elts:
            hostname = host_elt.find("host").text
            aliases_elt = host_elt.find("aliases")
            if hostname == "other":
                items = aliases_elt.findall("item") if aliases_elt is not None else []
                self.assertEqual(
                    len(items), 0, 'Host "other" should have no alias items but got %d — aliases bled from "server" due to positional matching' % len(items)
                )
            elif hostname == "server":
                items = aliases_elt.findall("item") if aliases_elt is not None else []
                self.assertEqual(len(items), 2, 'Host "server" should have 2 alias items but got %d' % len(items))
                self.assertEqual([{child.tag: child.text for child in item} for item in items], obj["hosts"][1]["aliases"])
            else:
                self.fail("Unexpected host element with hostname %r in result XML" % hostname)

    def test_dns_resolver_preserve_host_aliases(self):
        """Preserve nested aliases when adding a host."""
        self.config_file = "pfsense_dns_resolver_config_hosts_aliases.xml"
        obj = dict(preserve=True, hosts=[dict(host="new", domain="example.com", ip="10.0.0.3")])
        with set_module_args(self.args_from_var(obj)):
            self.execute_module(changed=True)
            self.assertTrue(self.load_xml_result())
        hosts = self.xml_result.find("unbound").findall("hosts")
        self.assertEqual([host.findtext("host") for host in hosts], ["server", "other", "new"])
        self.assertEqual([item.findtext("host") for item in hosts[0].findall("aliases/item")], ["alias1", "alias2"])
        self.assertEqual(hosts[1].findall("aliases/item"), [])
        self.assertEqual(hosts[2].findall("aliases/item"), [])

    def test_dns_resolver_clear_host_aliases(self):
        """Explicitly empty aliases remove existing items."""
        self.config_file = "pfsense_dns_resolver_config_hosts_aliases.xml"
        obj = dict(preserve=True, hosts=[dict(host="server", domain="example.com", ip="10.0.0.1", aliases=[])])
        with set_module_args(self.args_from_var(obj)):
            self.execute_module(changed=True)
            self.assertTrue(self.load_xml_result())
        hosts = self.xml_result.find("unbound").findall("hosts")
        self.assertEqual([host.findtext("host") for host in hosts], ["server", "other"])
        self.assertEqual(hosts[0].findall("aliases/item"), [])

    def test_dns_resolver_absent_disables_resolver(self):
        """state=absent removes the enable flag instead of the unbound root element"""
        obj = dict()
        with set_module_args(self.args_from_var(obj, state="absent")):
            self.execute_module(changed=True)
            self.assertTrue(self.load_xml_result())
        unbound = self.xml_result.find("unbound")
        self.assertIsNotNone(unbound)
        self.assertIsNone(unbound.find("enable"))

    def test_dns_resolver_domainoverrides_forward_tls_upstream(self):
        """A domain override with TLS disabled omits the nested flag."""
        obj = dict(domainoverrides=[dict(domain="test.example.com", descr="A description", forward_tls_upstream=False, ip="10.0.0.3", tls_hostname="")])
        with set_module_args(self.args_from_var(obj)):
            result = self.execute_module(changed=True)
        override = dict(obj["domainoverrides"][0])
        del override["forward_tls_upstream"]
        self.assertEqual(result["diff"]["after"], dict(result["diff"]["before"], domainoverrides=override))

    def test_dns_resolver_qname_minimisation_noop(self):
        """qname_minimisation is already enabled"""
        self.do_module_test(dict(qname_minimisation=True), changed=False)

    def test_dns_resolver_qname_minimisation_enable(self):
        """qname_minimisation is stored as an empty qname-minimisation element"""
        self.config_file = "pfsense_dns_resolver_config.xml"
        obj = dict(qname_minimisation=True)
        with set_module_args(self.args_from_var(obj)):
            result = self.execute_module(changed=True, commands=["update dns_resolver pfsense_dns_resolver set qname_minimisation=True"])
        self.assertEqual(result["diff"]["after"], dict(result["diff"]["before"], **{"qname-minimisation": ""}))

    def test_dns_resolver_qname_minimisation_disable(self):
        """disabling qname_minimisation removes its element"""
        obj = dict(qname_minimisation=False)
        self.do_module_test(obj, command="update dns_resolver pfsense_dns_resolver set qname_minimisation=False")

    def test_dns_resolver_qname_minimisation_strict(self):
        """enable strict query name minimisation"""
        obj = dict(qname_minimisation=True, qname_minimisation_strict=True)
        self.do_module_test(obj, command="update dns_resolver pfsense_dns_resolver set qname_minimisation_strict=True")

    def test_dns_resolver_infra_keep_probing_enable(self):
        """infra_keep_probing is stored as enabled, even where pfSense already treats a missing value as enabled"""
        obj = dict(infra_keep_probing=True)
        self.do_module_test(obj, command="update dns_resolver pfsense_dns_resolver set infra_keep_probing='enabled'")

    def test_dns_resolver_infra_keep_probing_disable(self):
        """infra_keep_probing is stored as disabled"""
        obj = dict(infra_keep_probing=False)
        self.do_module_test(obj, command="update dns_resolver pfsense_dns_resolver set infra_keep_probing='disabled'")

    def test_dns_resolver_infra_keep_probing_disable_enabled(self):
        """disabling infra_keep_probing changes the stored value"""
        self.config_file = "pfsense_dns_resolver_config.xml"
        obj = dict(infra_keep_probing=False)
        with set_module_args(self.args_from_var(obj)):
            result = self.execute_module(changed=True, commands=["update dns_resolver pfsense_dns_resolver set infra_keep_probing='disabled'"])
        self.assertEqual(result["diff"]["before"]["infra_keep_probing"], "enabled")
        self.assertEqual(result["diff"]["after"], dict(result["diff"]["before"], infra_keep_probing="disabled"))

    def test_dns_resolver_sock_queue_timeout(self):
        """set sock_queue_timeout"""
        obj = dict(sock_queue_timeout=5)
        self.do_module_test(obj, command="update dns_resolver pfsense_dns_resolver set sock_queue_timeout='5'")

    def test_dns_resolver_sock_queue_timeout_invalid(self):
        """sock_queue_timeout cannot be negative"""
        obj = dict(sock_queue_timeout=-1)
        self.do_module_test(obj, failed=True, msg="sock_queue_timeout must be 0 or more")

    def test_dns_resolver_sslcert_shared_description(self):
        """a description shared by several certificates gives a module failure that names it"""
        self.certs = CERTS
        obj = dict(enablessl=True, sslcert="DNS over TLS")
        msg = "Found multiple certificates with description 'DNS over TLS'. Set sslcert to the refid of the one to use."
        self.do_module_test(obj, failed=True, msg=msg)

    def test_dns_resolver_sslcert_description_or_refid(self):
        """sslcert takes the refid of a certificate when no certificate has it as description"""
        self.certs = CERTS
        with set_module_args(self.args_from_var(dict(enablessl=True, sslcert="DNS over TLS single"))):
            result = self.execute_module(changed=True)
        self.assertEqual(result["diff"]["after"]["sslcertref"], "6a1b2c3d4e5f3")

        with set_module_args(self.args_from_var(dict(enablessl=True, sslcert="6a1b2c3d4e5f2"))):
            result = self.execute_module(changed=True)
        self.assertEqual(result["diff"]["after"]["sslcertref"], "6a1b2c3d4e5f2")

        # a description wins over a refid
        self.certs = CERTS + CERT.format("6a1b2c3d4e5f4", "6a1b2c3d4e5f2")
        with set_module_args(self.args_from_var(dict(enablessl=True, sslcert="6a1b2c3d4e5f2"))):
            result = self.execute_module(changed=True)
        self.assertEqual(result["diff"]["after"]["sslcertref"], "6a1b2c3d4e5f4")

    def test_dns_resolver_ports_and_certificate_logged(self):
        """the commands show the values of port, tlsport and sslcertref"""
        self.config_file = "pfsense_dns_resolver_config.xml"
        self.certs = CERTS
        obj = dict(port=5353, tlsport=8853, sslcert="DNS over TLS single")
        command = "update dns_resolver pfsense_dns_resolver set port='5353', tlsport='8853', sslcertref='6a1b2c3d4e5f3'"
        with set_module_args(self.args_from_var(obj)):
            self.execute_module(changed=True, commands=[command])

        self.config_file = "pfsense_dns_resolver_config_init.xml"
        with set_module_args(self.args_from_var(obj)):
            result = self.execute_module(changed=True)
        self.assertIn(", port='5353', tlsport='8853', sslcertref='6a1b2c3d4e5f3', ", result["commands"][0])

    def test_dns_resolver_sslcert_not_found(self):
        """sslcert must be the description or the refid of a certificate"""
        self.certs = CERTS
        obj = dict(enablessl=True, sslcert="Missing")
        self.do_module_test(obj, failed=True, msg="sslcert, Missing is not a valid description or refid of cert")

    def test_dns_resolver_advanced_options_noop(self):
        """values stored by the web GUI are left unchanged"""
        self.config_file = "pfsense_dns_resolver_config.xml"
        obj = dict(infra_keep_probing=True, sock_queue_timeout=0, qname_minimisation_strict=False)
        self.do_module_test(obj, changed=False)

    def test_dns_resolver_flags_enable(self):
        """the flags are stored as empty elements"""
        obj = dict(dnsrecordcache=True, aggressivensec=True, disable_auto_added_host_entries=True, use_caps=True)
        command = "update dns_resolver pfsense_dns_resolver set dnsrecordcache=True, aggressivensec=True, disable_auto_added_host_entries=True, use_caps=True"
        self.do_module_test(obj, command=command)

    def test_dns_resolver_flags_disable(self):
        """disabling a flag removes its element and leaves the other flags alone"""
        flags = "".join("<{0}></{0}>".format(flag) for flag in DNS_RESOLVER_FLAGS)
        result = self.run_with_config(dict(dnsrecordcache=False, use_caps=False), unbound=flags)
        self.assertEqual(result["commands"], ["update dns_resolver pfsense_dns_resolver set dnsrecordcache=False, use_caps=False"])
        self.assertEqual(
            [elt.tag for elt in self.stored_unbound()], ["enable", "aggressivensec", "disable_auto_added_access_control", "disable_auto_added_host_entries"]
        )

    def test_dns_resolver_flags_noop(self):
        """flags already stored as requested are left unchanged"""
        flags = "".join("<{0}></{0}>".format(flag) for flag in DNS_RESOLVER_FLAGS[:4])
        obj = dict(dnsrecordcache=True, aggressivensec=True, disable_auto_added_access_control=True, disable_auto_added_host_entries=True, use_caps=False)
        self.run_with_config(obj, unbound=flags + "<acls><aclname>lan</aclname></acls>", changed=False)

    def test_dns_resolver_access_control_without_acl(self):
        """without an access list, disabling the automatic access control warns that only the firewall gets answers"""
        with patch.object(pfsense_dns_resolver.AnsibleModule, "warn") as warn:
            result = self.run_with_config(dict(disable_auto_added_access_control=True))
        warn.assert_called_once_with("disable_auto_added_access_control is set and the DNS Resolver has no access list: it will only answer this firewall")
        self.assertEqual(result["commands"], ["update dns_resolver pfsense_dns_resolver set disable_auto_added_access_control=True"])
        self.assertIsNotNone(self.stored_unbound().find("disable_auto_added_access_control"))

    def test_dns_resolver_access_control_with_acl(self):
        """with an access list, disabling the automatic access control does not warn"""
        with patch.object(pfsense_dns_resolver.AnsibleModule, "warn") as warn:
            self.run_with_config(dict(disable_auto_added_access_control=True), unbound="<acls><aclname>lan</aclname></acls>")
        warn.assert_not_called()

    def test_dns64_legacy_enable(self):
        """up to configuration version 24.0, dns64 is an empty element and the prefix is split into dns64prefix and dns64netbits"""
        result = self.run_with_config(dict(dns64=True, dns64_prefix="2001:db8:64::/64"), version="24.0")
        self.assertEqual(result["commands"], ["update dns_resolver pfsense_dns_resolver set dns64=True, dns64_prefix='2001:db8:64::/64'"])
        self.assertEqual(
            [(elt.tag, elt.text) for elt in self.stored_unbound()],
            [("enable", None), ("dns64", None), ("dns64prefix", "2001:db8:64::"), ("dns64netbits", "64")],
        )

    def test_dns64_legacy_default_prefix(self):
        """an empty prefix is stored with the default prefix length of the page"""
        result = self.run_with_config(dict(dns64=True, dns64_prefix=""), version="23.3")
        self.assertEqual(result["commands"], ["update dns_resolver pfsense_dns_resolver set dns64=True, dns64_prefix=''"])
        self.assertEqual(
            [(elt.tag, elt.text) for elt in self.stored_unbound()], [("enable", None), ("dns64", None), ("dns64prefix", None), ("dns64netbits", "96")]
        )

    def test_dns64_legacy_disable(self):
        """disabling DNS64 only removes the dns64 element, as the page of these versions does"""
        unbound = "<dns64></dns64><dns64prefix>2001:db8:64::</dns64prefix><dns64netbits>64</dns64netbits>"
        result = self.run_with_config(dict(dns64=False), unbound=unbound, version="24.0")
        self.assertEqual(result["commands"], ["update dns_resolver pfsense_dns_resolver set dns64=False"])
        self.assertEqual([elt.tag for elt in self.stored_unbound()], ["enable", "dns64prefix", "dns64netbits"])

    def test_dns64_legacy_noop(self):
        """DNS64 settings already stored as requested are left unchanged"""
        unbound = "<dns64></dns64><dns64prefix>2001:db8:64::</dns64prefix><dns64netbits>64</dns64netbits>"
        self.run_with_config(dict(dns64=True, dns64_prefix="2001:db8:64::/64"), unbound=unbound, version="24.0", changed=False)

    @parameterized.expand([["2001:db8:64::"], ["2001:db8:64::/0"], ["2001:db8:64::/128"], ["64.0.0.0/8"], ["bad/64"]])
    def test_dns64_legacy_invalid_prefix(self, prefix):
        """the page of these versions takes an IPv6 address and a prefix length from 1 to 96"""
        msg = "dns64_prefix must be an IPv6 prefix in CIDR notation, with a length from 1 to 96"
        self.run_with_config(dict(dns64=True, dns64_prefix=prefix), version="24.0", failed=True, msg=msg)

    def test_dns64_legacy_localhost(self):
        """these versions have no DNS64 for Localhost setting"""
        msg = "allow_dns64_for_localhost is not supported with configuration version 24.0"
        self.run_with_config(dict(allow_dns64_for_localhost=False), version="24.0", failed=True, msg=msg)

    def test_dns64_enable(self):
        """since configuration version 24.1, the DNS64 settings are stored under a dns64 element"""
        obj = dict(dns64=True, dns64_prefix="2001:db8:64::/96", allow_dns64_for_localhost=True)
        result = self.run_with_config(obj, system=NAT64_OVERRIDE)
        self.assertEqual(
            result["commands"], ["update dns_resolver pfsense_dns_resolver set dns64=True, dns64_prefix='2001:db8:64::/96', allow_dns64_for_localhost=True"]
        )
        dns64 = self.stored_unbound().find("dns64")
        self.assertEqual([(elt.tag, elt.text) for elt in dns64], [("enable", None), ("prefix", "2001:db8:64::/96"), ("allow_dns64_for_localhost", None)])
        self.assertEqual(result["diff"]["after"]["dns64"], dict(enable="", prefix="2001:db8:64::/96", allow_dns64_for_localhost=""))

    def test_dns64_enable_default_prefix(self):
        """DNS64 with the well-known prefix needs no prefix override"""
        result = self.run_with_config(dict(dns64=True, dns64_prefix=""))
        self.assertEqual(result["commands"], ["update dns_resolver pfsense_dns_resolver set dns64=True"])
        self.assertEqual([(elt.tag, elt.text) for elt in self.stored_unbound().find("dns64")], [("enable", None)])

    def test_dns64_prefix_without_override(self):
        """the page only stores a prefix when the system allows NAT64 prefix overrides"""
        msg = "dns64_prefix requires NAT64 prefix overrides to be allowed (System > Advanced > Firewall & NAT, allow_nat64_prefix_override)"
        self.run_with_config(dict(dns64=True, dns64_prefix="2001:db8:64::/96"), failed=True, msg=msg)

    @parameterized.expand([["2001:db8:64::/80"], ["2001:db8:64::"], ["2001:db8:64::/129"], ["64.0.0.0/96"]])
    def test_dns64_invalid_prefix(self, prefix):
        """validate_nat64_prefix() takes the prefix lengths of RFC 6052"""
        msg = "dns64_prefix must be an IPv6 prefix in CIDR notation, with a length 32, 40, 48, 56, 64 or 96"
        self.run_with_config(dict(dns64=True, dns64_prefix=prefix), system=NAT64_OVERRIDE, failed=True, msg=msg)

    def test_dns64_disable_keeps_prefix(self):
        """disabling DNS64 only removes dns64/enable, as the page does"""
        unbound = "<dns64><enable></enable><prefix>2001:db8:64::/96</prefix></dns64>"
        result = self.run_with_config(dict(dns64=False), unbound=unbound, system=NAT64_OVERRIDE)
        self.assertEqual(result["commands"], ["update dns_resolver pfsense_dns_resolver set dns64=False"])
        self.assertEqual([(elt.tag, elt.text) for elt in self.stored_unbound().find("dns64")], [("prefix", "2001:db8:64::/96")])

    def test_dns64_disable_and_clear(self):
        """the dns64 element is removed once it is empty, as the page does; clearing the prefix needs no prefix override"""
        unbound = "<dns64><enable></enable><prefix>2001:db8:64::/96</prefix></dns64>"
        result = self.run_with_config(dict(dns64=False, dns64_prefix="", allow_dns64_for_localhost=False), unbound=unbound)
        self.assertEqual(result["commands"], ["update dns_resolver pfsense_dns_resolver set dns64=False, dns64_prefix=none"])
        self.assertIsNone(self.stored_unbound().find("dns64"))
        self.assertNotIn("dns64", result["diff"]["after"])

    def test_dns64_noop(self):
        """DNS64 settings already stored as requested are left unchanged"""
        unbound = "<dns64><enable></enable><prefix>2001:db8:64::/96</prefix></dns64>"
        obj = dict(dns64=True, dns64_prefix="2001:db8:64::/96", allow_dns64_for_localhost=False)
        self.run_with_config(obj, unbound=unbound, system=NAT64_OVERRIDE, changed=False)

    def test_dns64_enable_keeps_other_fields(self):
        """enabling DNS64 leaves the stored prefix and DNS64 for Localhost as they are"""
        unbound = "<dns64><prefix>2001:db8:64::/96</prefix><allow_dns64_for_localhost></allow_dns64_for_localhost></dns64>"
        result = self.run_with_config(dict(dns64=True), unbound=unbound, system=NAT64_OVERRIDE)
        self.assertEqual(result["commands"], ["update dns_resolver pfsense_dns_resolver set dns64=True"])
        self.assertEqual(
            [(elt.tag, elt.text) for elt in self.stored_unbound().find("dns64")],
            [("prefix", "2001:db8:64::/96"), ("allow_dns64_for_localhost", None), ("enable", None)],
        )

    def test_dns64_localhost_keeps_other_fields(self):
        """DNS64 for Localhost alone leaves DNS64 and its prefix as they are"""
        unbound = "<dns64><enable></enable><prefix>2001:db8:64::/96</prefix></dns64>"
        result = self.run_with_config(dict(allow_dns64_for_localhost=True), unbound=unbound, system=NAT64_OVERRIDE)
        self.assertEqual(result["commands"], ["update dns_resolver pfsense_dns_resolver set allow_dns64_for_localhost=True"])
        self.assertEqual(
            [(elt.tag, elt.text) for elt in self.stored_unbound().find("dns64")],
            [("enable", None), ("prefix", "2001:db8:64::/96"), ("allow_dns64_for_localhost", None)],
        )

    def test_dns64_clear_prefix_keeps_other_fields(self):
        """clearing the prefix leaves DNS64 and DNS64 for Localhost as they are"""
        unbound = "<dns64><enable></enable><prefix>2001:db8:64::/96</prefix><allow_dns64_for_localhost></allow_dns64_for_localhost></dns64>"
        result = self.run_with_config(dict(dns64_prefix=""), unbound=unbound)
        self.assertEqual(result["commands"], ["update dns_resolver pfsense_dns_resolver set dns64_prefix=none"])
        self.assertEqual([(elt.tag, elt.text) for elt in self.stored_unbound().find("dns64")], [("enable", None), ("allow_dns64_for_localhost", None)])
