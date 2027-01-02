# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import base64
import xml.etree.ElementTree as ET

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.community.internal_test_tools.tests.unit.compat.mock import patch
from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import AnsibleExitJson, set_module_args
from ansible_collections.pfsensible.core.plugins.modules import pfsense_openvpn_client
from .pfsense_module import TestPFSenseModule

KEY = base64.b64encode(b"-----BEGIN OpenVPN Static key V1-----\n0123456789abcdef\n-----END OpenVPN Static key V1-----\n").decode()
REDACTED = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"


class TestPFSenseOpenVPNClientModule(TestPFSenseModule):
    module = pfsense_openvpn_client

    def __init__(self, *args, **kwargs):
        super(TestPFSenseOpenVPNClientModule, self).__init__(*args, **kwargs)
        self.config_file = "pfsense_openvpn_config.xml"
        self.pfmodule = pfsense_openvpn_client.PFSenseOpenVPNClientModule

    def setUp(self):
        super(TestPFSenseOpenVPNClientModule, self).setUp()
        mock_php = patch("ansible_collections.pfsensible.core.plugins.module_utils.pfsense.PFSenseModule.php")
        self.php = mock_php.start()
        self.php.return_value = {"SHA256": "SHA256 (256-bit)"}
        self.addCleanup(mock_php.stop)

    def test_present_requires_server_address(self):
        with set_module_args(dict(name="c1", ca="OpenVPN CA")):
            self.execute_module(failed=True, msg="state is present but all of the following are missing: server_addr")

    def test_present_requires_mode_credential(self):
        for mode, credential in (("p2p_tls", "ca"), ("p2p_shared_key", "shared_key")):
            with self.subTest(mode=mode), set_module_args(dict(name="c1", mode=mode, server_addr="203.0.113.1")):
                self.execute_module(failed=True, msg="{0} is required for mode={1}".format(credential, mode))

    def test_openvpn_client_rejects_ipv4_in_ipv6_tunnel_network(self):
        obj = dict(name="c1", ca="OpenVPN CA", server_addr="203.0.113.1", data_ciphers=["AES-256-GCM"], tunnel_networkv6="192.0.2.0/24")
        with set_module_args(obj):
            self.execute_module(failed=True, msg="192.0.2.0/24 is not a valid IPv6 network")

    def test_client_flags_and_device_change(self):
        params = dict(name="c1", ca="OpenVPN CA", server_addr="203.0.113.1", data_ciphers=["AES-256-GCM"])
        flags = ("strictusercn", "gwredir", "gwredir6", "compression_push", "client2client", "dynamic_ip", "push_register_dns", "passtos")
        with set_module_args(dict(params, **dict.fromkeys(flags, True))):
            result = self.execute_module(changed=True)
            self.changed(False)
        client = ET.parse(self.tmp_file).find("openvpn/openvpn-client")
        for field in flags:
            self.assertEqual(client.findtext(field), "yes", field)
        self.assertIsNone(client.find("gwredirr6"))
        self.assertNotIn("openvpn_delete(", self.phpshell.call_args[0][0])
        self.phpshell.reset_mock()
        with set_module_args(dict(params, **dict.fromkeys(flags, False))):
            self.changed(True)
            self.changed(False)
        client = ET.parse(self.tmp_file).find("openvpn/openvpn-client")
        for field in flags:
            self.assertFalse(client.findtext(field), field)
        self.assertEqual(client.findtext("passtos"), "")
        self.assertNotIn("openvpn_delete(", self.phpshell.call_args[0][0])
        with set_module_args(dict(params, dev_mode="tap")):
            self.changed(True)
            self.changed(False)
        cmd = self.phpshell.call_args[0][0]
        delete = "openvpn_delete('client', array('vpnid' => '{0}'));".format(result["vpnid"])
        self.assertLess(cmd.index(delete), cmd.index("openvpn_resync("))
        self.assertLess(cmd.index("openvpn_resync("), cmd.index("services_unbound_configure(false)"))

    def test_client_ncp(self):
        params = dict(name="c1", ca="OpenVPN CA", server_addr="203.0.113.1", data_ciphers=["AES-256-GCM"])
        self.get_version.return_value = "2.6.0"
        with set_module_args(dict(params, ncp_enable=True)):
            self.execute_module(changed=True)
        tree = ET.parse(self.tmp_file)
        client = tree.find("openvpn/openvpn-client")
        self.assertEqual(client.findtext("ncp_enable"), "enabled")
        self.assertIsNone(client.find("enabled"))
        ET.SubElement(client, "enabled").text = "yes"
        tree.write(self.tmp_file)
        with set_module_args(dict(params, ncp_enable=False)):
            self.changed(True)
            self.changed(False)
        with set_module_args(params):
            self.changed(False)
        client = ET.parse(self.tmp_file).find("openvpn/openvpn-client")
        self.assertEqual(client.findtext("ncp_enable"), "disabled")
        self.assertIsNone(client.find("enabled"))
        for version in ("2.7.2", "24.03"):
            self.get_version.return_value = version
            with self.subTest(version=version), set_module_args(dict(params, ncp_enable=True)):
                self.execute_module(changed=True)
                self.changed(False)
                client = ET.parse(self.tmp_file).find("openvpn/openvpn-client")
                self.assertIsNone(client.find("ncp_enable"))
                self.assertIsNone(client.find("enabled"))

    def test_openvpn_client_authentication(self):
        self.assertTrue(pfsense_openvpn_client.OPENVPN_CLIENT_ARGUMENT_SPEC["auth_pass"]["no_log"])
        params = dict(name="c1", ca="OpenVPN CA", server_addr="203.0.113.1", data_ciphers=["AES-256-GCM"])
        password = "vpn-password<&"
        client_path = "openvpn/openvpn-client[description='c1']"
        with set_module_args(dict(params, auth_user="vpn-user", auth_pass=password)):
            result = self.execute_module(changed=True)
            self.assertEqual(result["diff"]["after"]["auth_user"], "vpn-user")
            self.assertEqual(result["diff"]["after"]["auth_pass"], REDACTED)
            self.assertNotIn(password, str(result))
            self.changed(False)

        with set_module_args(dict(params, auth_user="updated-user")):
            result = self.changed(True)
            for side in ("before", "after"):
                self.assertEqual(result["diff"][side]["auth_pass"], REDACTED)
            client = ET.parse(self.tmp_file).find(client_path)
            self.assertEqual(client.findtext("auth_user"), "updated-user")
            self.assertEqual(client.findtext("auth_pass"), password)

        clear = dict(params, auth_user="", auth_pass="")
        with set_module_args(dict(clear, _ansible_check_mode=True)):
            result = self.changed(True)
            self.assertEqual(result["diff"]["before"]["auth_pass"], REDACTED)
            self.assertEqual(result["diff"]["after"]["auth_pass"], "")
            self.assertEqual(ET.parse(self.tmp_file).findtext(client_path + "/auth_pass"), password)

        with set_module_args(clear):
            self.changed(True)
            self.changed(False)
        client = ET.parse(self.tmp_file).find(client_path)
        self.assertEqual(client.findtext("auth_user"), "")
        self.assertEqual(client.findtext("auth_pass"), "")

    def test_openvpn_client_vip(self):
        """a client bound to a VIP stores its interface and address apart, as the web GUI does"""
        obj = dict(name="c1", ca="OpenVPN CA", server_addr="203.0.113.1", interface="Backup WAN IP", data_ciphers=["AES-256-GCM"])
        with set_module_args(obj):
            result = self.execute_module(changed=True)
            self.assertEqual(result["diff"]["after"]["interface"], "_viptestcarp")
            self.assertEqual(result["diff"]["after"]["ipaddr"], "192.0.2.10")
            self.changed(False)
        obj["interface"] = "wan"
        with set_module_args(obj):
            result = self.changed(True)
            self.assertEqual(result["diff"]["after"]["interface"], "wan")
            self.assertEqual(result["diff"]["after"]["ipaddr"], "")
            self.changed(False)

    def test_openvpn_client_keys_hidden(self):
        """Ansible hides the keys given to the task, and the diff the stored ones"""
        self.assertTrue(pfsense_openvpn_client.OPENVPN_CLIENT_ARGUMENT_SPEC["tls"]["no_log"])
        self.assertTrue(pfsense_openvpn_client.OPENVPN_CLIENT_ARGUMENT_SPEC["shared_key"]["no_log"])
        for obj, key in (
            (dict(name="c1", ca="OpenVPN CA", server_addr="203.0.113.1", tls=KEY, data_ciphers=["AES-256-GCM"]), "tls"),
            (dict(name="c1", mode="p2p_shared_key", shared_key=KEY, server_addr="203.0.113.1", data_ciphers=["AES-256-GCM"]), "shared_key"),
        ):
            with self.subTest(key=key), set_module_args(obj):
                result = self.execute_module(changed=True)
                self.assertEqual(result["diff"]["after"][key], REDACTED)
                result = self.changed(False)
                self.assertEqual(result["diff"]["before"][key], REDACTED)
                self.assertEqual(result["diff"]["after"][key], REDACTED)

    def test_openvpn_client_module_args_keep_key(self):
        """a key given as text is encoded on a copy: the module arguments, which Ansible hides, keep it as given"""
        key = base64.b64decode(KEY).decode()
        module_args = {}

        def exit_json(module, **kwargs):
            module_args.update(module.params)
            raise AnsibleExitJson(kwargs)

        for param, mode in (("tls", "p2p_tls"), ("shared_key", "p2p_shared_key")):
            obj = {"name": "c1", "mode": mode, "ca": "OpenVPN CA", "server_addr": "203.0.113.1", "data_ciphers": ["AES-256-GCM"], param: key}
            with self.subTest(param=param), set_module_args(obj), patch.object(AnsibleModule, "exit_json", exit_json):
                self.execute_module(changed=True)
                self.assertEqual(module_args[param], key)
                stored = ET.parse(self.tmp_file).getroot().find("openvpn/openvpn-client[description='c1']").findtext(param)
                self.assertEqual(stored, KEY)

    def test_openvpn_client_invalid_key_not_shown(self):
        """the message for a key that is not recognized does not show the key"""
        obj = dict(name="c1", ca="OpenVPN CA", server_addr="203.0.113.1", tls=base64.b64encode(b"not a key").decode(), data_ciphers=["AES-256-GCM"])
        with set_module_args(obj):
            self.execute_module(failed=True, msg="Could not recognize tls key format")

    def edit_client(self, disable=None, assigned=None):
        """change the stored client c1: its disable element, or an interface assigned to it"""
        tree = ET.parse(self.tmp_file)
        if disable is not None:
            tree.getroot().find("openvpn/openvpn-client/disable").text = disable
        if assigned is not None:
            tree.getroot().find("interfaces").append(ET.fromstring("<opt1><if>{0}</if><descr>VPN</descr></opt1>".format(assigned)))
        tree.write(self.tmp_file)

    def stored_disable(self):
        """the stored client's disable element: None when it is missing"""
        return ET.parse(self.tmp_file).getroot().find("openvpn/openvpn-client").findtext("disable")

    def test_openvpn_client_disable(self):
        """disabled, stored as the web GUI does, then enabled"""
        obj = dict(name="c1", ca="OpenVPN CA", server_addr="203.0.113.1", data_ciphers=["AES-256-GCM"], disable=True)
        with set_module_args(obj):
            self.execute_module(changed=True)
            self.changed(False)
        self.assertEqual(self.stored_disable(), "")
        obj["disable"] = False
        with set_module_args(obj):
            self.changed(True)
            self.changed(False)
        self.assertIsNone(self.stored_disable())

    def test_openvpn_client_disabled_kept(self):
        """a client disabled by the web GUI, or by an earlier version, is left as it is"""
        obj = dict(name="c1", ca="OpenVPN CA", server_addr="203.0.113.1", data_ciphers=["AES-256-GCM"], disable=True)
        for disable in ("", "yes"):
            with self.subTest(disable=disable), set_module_args(obj):
                self.execute_module(changed=True)
                self.edit_client(disable=disable)
                self.changed(False)
                self.assertEqual(self.stored_disable(), disable)

    def test_openvpn_client_disable_assigned(self):
        """a client whose interface is assigned cannot be disabled, as in the web GUI"""
        obj = dict(name="c1", ca="OpenVPN CA", server_addr="203.0.113.1", data_ciphers=["AES-256-GCM"])
        with set_module_args(obj):
            result = self.execute_module(changed=True)
        self.edit_client(assigned="ovpnc{0}".format(result["vpnid"]))
        obj["disable"] = True
        with set_module_args(obj):
            result = self.failed()
        self.assertEqual(
            result["msg"],
            "Cannot disable the OpenVPN instance while the interface ovpnc3 is assigned. Remove the interface assignment first.",
        )

    def test_openvpn_client_vip_prefix(self):
        """vip: and a VIP's address, as pfsense_ipsec takes it"""
        obj = dict(name="c1", ca="OpenVPN CA", server_addr="203.0.113.1", interface="vip:192.0.2.10", data_ciphers=["AES-256-GCM"])
        with set_module_args(obj):
            result = self.execute_module(changed=True)
            self.assertEqual(result["diff"]["after"]["interface"], "_viptestcarp")
            self.assertEqual(result["diff"]["after"]["ipaddr"], "192.0.2.10")
            self.changed(False)

    def test_openvpn_client_invalid_interface(self):
        """what the web GUI does not offer fails"""
        for interface, msg in (
            (
                "wan2",
                '"wan2" is not a valid interface for OpenVPN. Use an interface, a gateway group, any, lo0, '
                "or vip: followed by the description or the address of a virtual IP.",
            ),
            ("vip:Renamed VIP", 'Cannot find virtual IP "Renamed VIP". OpenVPN can bind to IP alias and CARP virtual IPs.'),
        ):
            obj = dict(name="c1", ca="OpenVPN CA", server_addr="203.0.113.1", interface=interface, data_ciphers=["AES-256-GCM"])
            with self.subTest(interface=interface), set_module_args(obj):
                self.execute_module(failed=True, msg=msg)
