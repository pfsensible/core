# Copyright: (c) 2022, Orion Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import xml.etree.ElementTree as ET

from ansible_collections.pfsensible.core.plugins.modules import pfsense_openvpn_override
from .pfsense_module import TestPFSenseModule, set_module_args


class TestPFSenseOpenVPNOverrideModule(TestPFSenseModule):
    module = pfsense_openvpn_override

    def __init__(self, *args, **kwargs):
        super(TestPFSenseOpenVPNOverrideModule, self).__init__(*args, **kwargs)
        self.config_file = "pfsense_openvpn_config.xml"
        self.pfmodule = pfsense_openvpn_override.PFSenseOpenVPNOverrideModule

    def get_target_elt(self, obj, absent=False, module_result=None):
        """return target elt from XML"""
        root_elt = self.xml_result.getroot().find("openvpn")
        result = root_elt.findall("openvpn-csc[common_name='{0}']".format(obj["name"]))
        if len(result) == 1:
            return result[0]
        elif len(result) > 1:
            self.fail("Found multiple OpenVPN overrides for name {0}.".format(obj["name"]))
        else:
            return None

    def check_target_elt(self, obj, target_elt):
        """check XML definition of target elt"""

        self.check_param_equal(obj, target_elt, "name", xml_field="common_name")
        self.check_param_bool(obj, target_elt, "disable")
        self.check_param_bool(obj, target_elt, "block", default=False, value_true="yes")
        self.check_param_equal(obj, target_elt, "tunnel_network")
        self.check_param_equal(obj, target_elt, "tunnel_networkv6")
        self.check_param_equal(obj, target_elt, "local_network")
        self.check_param_equal(obj, target_elt, "local_networkv6")
        self.check_param_equal(obj, target_elt, "remote_network")
        self.check_param_equal(obj, target_elt, "remote_networkv6")
        self.check_param_bool(obj, target_elt, "gwredir", default=False, value_true="yes")
        self.check_param_bool(obj, target_elt, "push_reset", default=False, value_true="yes")

    ##############
    # tests
    #
    def test_openvpn_override_create(self):
        """test creation of a new OpenVPN override"""
        obj = dict(name="vpnuser1", block=True)
        self.do_module_test(obj, command="create openvpn_override 'vpnuser1', common_name='vpnuser1'")

    def test_openvpn_override_delete(self):
        """test deletion of a OpenVPN override"""
        obj = dict(name="delvpnuser")
        self.do_module_test(obj, command="delete openvpn_override 'delvpnuser'", delete=True)

    def test_openvpn_override_update_noop(self):
        """test not updating a OpenVPN override"""
        obj = dict(name="delvpnuser", gwredir=True, server_list=1, custom_options="ifconfig-push 10.8.0.1 255.255.255.0")
        self.do_module_test(obj, changed=False)

    def test_openvpn_override_update_network(self):
        """test updating network of a OpenVPN override"""
        obj = dict(name="delvpnuser", gwredir=True, server_list=1, custom_options="ifconfig-push 10.8.0.1 255.255.255.0", tunnel_network="10.10.10.10/24")
        self.do_module_test(obj, command="update openvpn_override 'delvpnuser' set ")

    def test_move_override_between_servers(self):
        params = dict(name="delvpnuser", server_list=["2"])
        with set_module_args(dict(params, _ansible_check_mode=True)):
            self.execute_module(changed=True)
            self.phpshell.assert_not_called()
        with set_module_args(params):
            self.changed(True)
            self.changed(False)
        self.phpshell.assert_called_once()
        cmd = self.phpshell.call_args[0][0]
        cleanup = "openvpn_delete_csc(array('common_name' => 'delvpnuser', 'server_list' => '1'));"
        self.assertLess(cmd.index(cleanup), cmd.index("openvpn_resync_csc("))
        self.assertLess(cmd.index("openvpn_resync_csc("), cmd.index("services_unbound_configure(false)"))
        with set_module_args(dict(params, block=True)):
            self.changed(True)
        self.assertNotIn("openvpn_delete_csc", self.phpshell.call_args[0][0])

    def test_apply_failure_after_save(self):
        self.phpshell.return_value = (1, "", "apply failed")
        with set_module_args(dict(name="delvpnuser", block=True)):
            result = self.execute_module(failed=True, msg="OpenVPN configuration was saved, but pfSense could not apply it")
        self.assertTrue(result["changed"])
        self.assertEqual(result["rc"], 1)

    def stored_disable(self):
        """the stored override's disable element: None when it is missing"""
        return ET.parse(self.tmp_file).getroot().find("openvpn/openvpn-csc[common_name='delvpnuser']").findtext("disable")

    def test_openvpn_override_disable(self):
        """test disabling an OpenVPN override, then enabling it again"""
        obj = dict(name="delvpnuser", gwredir=True, server_list=["1"], custom_options="ifconfig-push 10.8.0.1 255.255.255.0")
        for enabled_params in (dict(obj, disable=False), obj):
            with self.subTest(params=enabled_params):
                with set_module_args(dict(obj, disable=True)):
                    self.execute_module(changed=True)
                    self.changed(False)
                self.assertEqual(self.stored_disable(), "")

                with set_module_args(dict(enabled_params, _ansible_check_mode=True)):
                    self.changed(True)
                self.assertEqual(self.stored_disable(), "")
                with set_module_args(enabled_params):
                    self.changed(True)
                    self.changed(False)
                self.assertIsNone(self.stored_disable())

    def apply_override(self, changed=True, **params):
        """Apply twice and read the persisted override."""
        with set_module_args(dict(name="test-user", **params)):
            self.changed(changed)
            self.changed(False)
        return ET.parse(self.tmp_file).find("openvpn/openvpn-csc[common_name='test-user']")

    def test_override_boolean_styles(self):
        """Only newer versions check for the presence of push_reset."""
        for version, enabled, disabled in [("21.7", "yes", ""), ("23.4", "", None)]:
            with self.subTest(version=version):
                self.load_fixtures()
                tree = ET.parse(self.tmp_file)
                tree.find("version").text = version
                tree.write(self.tmp_file)
                entry = self.apply_override(block=True, gwredir=True, push_reset=True)
                self.assertEqual(entry.findtext("block"), "yes")
                self.assertEqual(entry.findtext("gwredir"), "yes")
                self.assertEqual(entry.findtext("push_reset"), enabled)
                entry = self.apply_override(block=False, gwredir=False, push_reset=False)
                self.assertEqual(entry.findtext("block"), "")
                self.assertIsNone(entry.find("gwredir"))
                self.assertEqual(entry.findtext("push_reset"), disabled)

    def test_override_netbios(self):
        self.load_fixtures()
        entry = self.apply_override(netbios_enable=True, netbios_ntype="h-node", wins_server1="192.0.2.1", nbdd_server2="2001:db8::1")
        self.assertEqual(entry.findtext("netbios_enable"), "yes")
        self.assertEqual(entry.findtext("netbios_ntype"), "8")
        self.assertEqual(entry.findtext("netbios_scope"), "")
        self.assertEqual(entry.findtext("wins_server1"), "192.0.2.1")
        self.assertEqual(entry.findtext("wins_server2"), "")
        self.assertEqual(entry.findtext("nbdd_server1"), "")
        self.assertEqual(entry.findtext("nbdd_server2"), "2001:db8::1")
        self.assertIsNone(entry.find("wins_server_enable"))
        self.apply_override(changed=False)
        with set_module_args(dict(name="test-user", netbios_enable=False, _ansible_check_mode=True)):
            self.changed(True)
        self.apply_override(changed=False)
        entry = self.apply_override(netbios_enable=False)
        self.assertEqual(entry.findtext("netbios_enable"), "")
        for field in ("netbios_ntype", "netbios_scope", "wins_server1", "wins_server2", "nbdd_server1", "nbdd_server2"):
            self.assertIsNone(entry.find(field))

    def test_override_legacy_wins_checkbox(self):
        self.load_fixtures()
        self.apply_override(netbios_enable=True, wins_server2="192.0.2.2")
        tree = ET.parse(self.tmp_file)
        ET.SubElement(tree.find("openvpn/openvpn-csc[common_name='test-user']"), "wins_server_enable").text = "yes"
        tree.write(self.tmp_file)
        entry = self.apply_override(netbios_enable=True, wins_server_enable=True)
        self.assertIsNone(entry.find("wins_server_enable"))
        self.assertEqual(entry.findtext("wins_server2"), "192.0.2.2")
        entry = self.apply_override(wins_server_enable=False)
        self.assertIsNone(entry.find("wins_server1"))
        self.assertIsNone(entry.find("wins_server2"))
        self.assertEqual(entry.findtext("netbios_enable"), "yes")

    def test_override_invalid_netbios(self):
        for options, message in [
            (dict(wins_server1="192.0.2.1"), "wins_server1 requires netbios_enable."),
            (dict(netbios_enable=True, nbdd_server1="bad"), "nbdd_server1 must be an IP address."),
            (dict(netbios_enable=True, wins_server_enable=False, wins_server2="192.0.2.2"), "WINS addresses cannot be used with wins_server_enable=false."),
        ]:
            self.do_module_test(dict(name="test-user", **options), failed=True, msg=message)

    ##############
    # misc
    #
    def test_create_openvpn_override_invalid_network(self):
        """test creation of a new OpenVPN override with invalid network"""
        obj = dict(name="delvpnuser", remote_network="30.4.3.3/24")
        self.do_module_test(obj, failed=True, msg="A valid IPv4 network must be specified for remote_network.")

    def test_openvpn_override_ipv6_networks(self):
        obj = dict(name="vpnuser6", tunnel_networkv6="2001:db8::2/64", local_networkv6="2001:db8:1::/64,2001:db8:2::/64", remote_networkv6="2001:db8:3::/64")
        self.do_module_test(obj, command="create openvpn_override 'vpnuser6', common_name='vpnuser6'")

    def test_openvpn_override_rejects_ipv4_in_ipv6_networks(self):
        network = "192.0.2.0/24"
        self.do_module_test(dict(name="vpnuser6", tunnel_networkv6=network), failed=True, msg=f"{network} is not a valid IPv6 network")
        for field in ("local_networkv6", "remote_networkv6"):
            with self.subTest(field=field):
                self.do_module_test(
                    dict(name="vpnuser6", **{field: f"2001:db8::/64,{network}"}),
                    failed=True,
                    msg=f"A valid IPv6 network or alias must be specified for {field}.",
                )

    def test_delete_nonexistent_openvpn_override(self):
        """test deletion of an nonexistent OpenVPN override"""
        obj = dict(name="novpnuser")
        self.do_module_test(obj, commmand=None, state="absent", changed=False)
