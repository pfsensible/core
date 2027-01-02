# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import base64
import json
import xml.etree.ElementTree as ET

from ansible_collections.community.internal_test_tools.tests.unit.compat.mock import patch
from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args
from ansible_collections.pfsensible.core.plugins.modules import pfsense_openvpn_aggregate
from .pfsense_module import TestPFSenseModule
from .test_pfsense_openvpn_server import OTHER_TLSKEY, REDACTED, TLSKEY

# ovpns2 and delvpnuser as the fixture has them
SERVER2 = dict(name="ovpns2", mode="p2p_tls", ca="OpenVPN CA", local_port=1195, tls=TLSKEY, tls_type="auth")
OVERRIDE = dict(name="delvpnuser", gwredir=True, server_list=["1"], custom_options="ifconfig-push 10.8.0.1 255.255.255.0")
CLIENT = "<openvpn-client><vpnid>3</vpnid><description>ovpnc3</description><mode>p2p_tls</mode></openvpn-client>"
SERVER2_COPY = "<openvpn-server><vpnid>5</vpnid><description>ovpns2</description><mode>p2p_tls</mode></openvpn-server>"


class TestPFSenseOpenVPNAggregateModule(TestPFSenseModule):
    module = pfsense_openvpn_aggregate

    def __init__(self, *args, **kwargs):
        super(TestPFSenseOpenVPNAggregateModule, self).__init__(*args, **kwargs)
        self.config_file = "pfsense_openvpn_config.xml"
        self.extra = [CLIENT]
        self.calls = []

    def setUp(self):
        super(TestPFSenseOpenVPNAggregateModule, self).setUp()
        mock_run_command = patch("ansible.module_utils.basic.AnsibleModule.run_command")
        mock_run_command.start().return_value = (0, base64.b64decode(TLSKEY.encode()).decode(), "")
        self.addCleanup(mock_run_command.stop)
        mock_php = patch("ansible_collections.pfsensible.core.plugins.module_utils.pfsense.PFSenseModule.php")
        mock_php.start().return_value = {"SHA256": "SHA256 (256-bit)"}
        self.addCleanup(mock_php.stop)
        self.phpshell.side_effect = self.record_phpshell

    def load_fixtures(self):
        """the fixture with a client, and the extra entries of the test"""
        super(TestPFSenseOpenVPNAggregateModule, self).load_fixtures()
        tree = ET.parse(self.tmp_file)
        for extra in self.extra:
            tree.getroot().find("openvpn").append(ET.fromstring(extra))
        tree.write(self.tmp_file)

    def record_phpshell(self, command):
        """keep each PHP command with config.xml as it was when it ran"""
        self.calls.append((command, ET.parse(self.tmp_file).getroot()))
        return (0, "", "")

    def run_aggregate(self, changed=True, **params):
        with set_module_args(params):
            return self.execute_module(changed=changed)

    def names(self, tag, field="description", root=None):
        if root is None:
            root = ET.parse(self.tmp_file).getroot()
        return [elt.findtext(field) for elt in root.find("openvpn").findall(tag)]

    def php_command(self):
        """the one PHP command run, once config.xml was written"""
        self.assertEqual(len(self.calls), 1, self.calls)
        return self.calls[0]

    def test_apply_failure(self):
        self.load_fixtures()
        self.phpshell.side_effect = None
        self.phpshell.return_value = (3, "private output", "resolver failed")
        with set_module_args(dict(aggregated_openvpn_clients=[dict(name="ovpnc3", state="absent")])):
            result = self.failed()
        self.assertTrue(result["changed"])
        self.assertEqual(result["rc"], 3)
        self.assertEqual(result["stderr"], "resolver failed")
        self.assertNotIn("private output", repr(result))

    def test_noop(self):
        result = self.run_aggregate(changed=False, aggregated_openvpn_servers=[SERVER2], aggregated_openvpn_overrides=[OVERRIDE], _ansible_diff=True)
        self.assertEqual(self.calls, [])
        self.assertNotIn("diff", result)

    def test_purge_servers_check_mode(self):
        result = self.run_aggregate(aggregated_openvpn_servers=[SERVER2], purge_openvpn_servers=True, _ansible_check_mode=True)
        self.assertEqual(result["result_openvpn_servers"], ["delete openvpn_server 'ovpns1'"])
        self.assertEqual(self.calls, [])
        self.assertEqual(self.names("openvpn-server"), ["ovpns1", "ovpns2"])

    def test_purge_servers(self):
        result = self.run_aggregate(aggregated_openvpn_servers=[SERVER2], purge_openvpn_servers=True)
        self.assertEqual(result["result_openvpn_servers"], ["delete openvpn_server 'ovpns1'"])
        (command, config) = self.php_command()
        self.assertIn("openvpn_delete('server', array('vpnid' => '1'));", command)
        self.assertNotIn("openvpn_resync", command)
        self.assertEqual(self.names("openvpn-server", root=config), ["ovpns2"])

    def test_purge_copies(self):
        self.extra = [CLIENT, SERVER2_COPY]
        result = self.run_aggregate(aggregated_openvpn_servers=[SERVER2], purge_openvpn_servers=True, _ansible_diff=True)
        self.assertEqual(result["result_openvpn_servers"], ["delete openvpn_server 'ovpns1'", "delete openvpn_server 'ovpns2'"])
        (command, config) = self.php_command()
        self.assertIn("openvpn_delete('server', array('vpnid' => '1'));\nopenvpn_delete('server', array('vpnid' => '5'));\n", command)
        self.assertEqual([elt.findtext("vpnid") for elt in config.find("openvpn").findall("openvpn-server")], ["2"])
        self.assertEqual([entry["vpnid"] for entry in result["diff"]["before"]["openvpn_servers"]], ["1", "2", "5"])
        self.assertEqual([entry["vpnid"] for entry in result["diff"]["after"]["openvpn_servers"]], ["2"])

    def test_purge_clients(self):
        result = self.run_aggregate(aggregated_openvpn_clients=[], purge_openvpn_clients=True)
        # pfsense_openvpn_client logs its commands as "openvpn"
        self.assertEqual(result["result_openvpn_clients"], ["delete openvpn 'ovpnc3'"])
        (command, config) = self.php_command()
        self.assertIn("openvpn_delete('client', array('vpnid' => '3'));", command)
        self.assertEqual(self.names("openvpn-client", root=config), [])

    def test_absent_client(self):
        self.run_aggregate(aggregated_openvpn_clients=[dict(name="ovpnc3", state="absent")])
        (command, config) = self.php_command()
        self.assertIn("openvpn_delete('client', array('vpnid' => '3'));", command)
        self.assertEqual(self.names("openvpn-client", root=config), [])

    def test_cleanup_before_resync(self):
        params = dict(
            aggregated_openvpn_servers=[dict(SERVER2, dev_mode="tap")],
            aggregated_openvpn_clients=[dict(name="ovpnc3", dev_mode="tap", ca="OpenVPN CA", server_addr="203.0.113.1", data_ciphers=["AES-256-GCM"])],
            aggregated_openvpn_overrides=[dict(OVERRIDE, server_list=["ovpns2"])],
        )
        self.run_aggregate(_ansible_check_mode=True, **params)
        self.assertEqual(self.calls, [])
        self.run_aggregate(**params)
        with set_module_args(params):
            self.changed(False)
        command, config = self.php_command()
        self.assertEqual(config.findtext("openvpn/openvpn-csc/server_list"), "2")
        for cleanup in (
            "openvpn_delete('server', array('vpnid' => '2'));",
            "openvpn_delete('client', array('vpnid' => '3'));",
            "openvpn_delete_csc(array('common_name' => 'delvpnuser', 'server_list' => '1'));",
        ):
            self.assertLess(command.index(cleanup), command.index("openvpn_resync("))
        self.assertEqual(command.count("services_unbound_configure(false)"), 1)
        self.assertLess(command.index("openvpn_resync_csc_all()"), command.index("services_unbound_configure(false)"))

    def test_clear_client_flags(self):
        self.extra = [CLIENT.replace("</openvpn-client>", "<passtos>yes</passtos><dynamic_ip>yes</dynamic_ip></openvpn-client>")]
        client = dict(name="ovpnc3", ca="OpenVPN CA", server_addr="203.0.113.1", data_ciphers=["AES-256-GCM"], passtos=False, dynamic_ip=False, gwredir6=True)
        with set_module_args(dict(aggregated_openvpn_clients=[client])):
            self.execute_module(changed=True)
            self.changed(False)
        cmd, config = self.php_command()
        self.assertNotIn("openvpn_delete(", cmd)
        stored = config.find("openvpn/openvpn-client")
        self.assertEqual(stored.findtext("passtos"), "")
        self.assertIsNone(stored.find("dynamic_ip"))
        self.assertEqual(stored.findtext("gwredir6"), "yes")

    def test_narrow_override_from_all_servers(self):
        self.extra.append("<openvpn-csc><common_name>everyone</common_name><server_list/></openvpn-csc>")
        self.run_aggregate(aggregated_openvpn_overrides=[dict(name="everyone", server_list=["1"])])
        command, config = self.php_command()
        self.assertEqual(config.findtext("openvpn/openvpn-csc[common_name='everyone']/server_list"), "1")
        cleanup = "openvpn_delete_csc(array('common_name' => 'everyone', 'server_list' => ''));"
        self.assertLess(command.index(cleanup), command.index("openvpn_resync_csc("))

    def test_update_server(self):
        result = self.run_aggregate(aggregated_openvpn_servers=[dict(SERVER2, tunnel_network="10.10.10.10/24")])
        self.assertEqual(result["result_openvpn_servers"], ["update openvpn_server 'ovpns2' set "])
        (command, config) = self.php_command()
        self.assertIn("if (in_array($ovpn['vpnid'], array('2'), true)) { openvpn_resync('server', $ovpn); }", command)
        self.assertIn("openvpn_resync_csc_all();", command)
        self.assertNotIn("openvpn_delete", command)
        self.assertNotIn("diff", result)

    def test_diff_reports_all_openvpn_sections_in_check_and_apply_modes(self):
        params = dict(
            aggregated_openvpn_servers=[dict(SERVER2, tunnel_network="10.10.10.10/24")],
            aggregated_openvpn_clients=[dict(name="ovpnc3", state="absent")],
            aggregated_openvpn_overrides=[dict(name="vpnuser1", server_list=["ovpns2"])],
            _ansible_diff=True,
        )
        diff = self.run_aggregate(_ansible_check_mode=True, **params)["diff"]
        before, after = diff["before"], diff["after"]
        self.assertEqual(self.calls, [])
        self.assertEqual(self.names("openvpn-client"), ["ovpnc3"])
        self.assertEqual(self.names("openvpn-csc", "common_name"), ["delvpnuser"])
        self.assertNotEqual(before["openvpn_servers"][1]["tunnel_network"], "10.10.10.10/24")
        self.assertEqual(after["openvpn_servers"][1]["tunnel_network"], "10.10.10.10/24")
        self.assertEqual(before["openvpn_servers"][1]["tls"], after["openvpn_servers"][1]["tls"])
        self.assertEqual([client["description"] for client in before["openvpn_clients"]], ["ovpnc3"])
        self.assertEqual(after["openvpn_clients"], [])
        self.assertEqual([override["common_name"] for override in before["openvpn_overrides"]], ["delvpnuser"])
        self.assertEqual([override["common_name"] for override in after["openvpn_overrides"]], ["delvpnuser", "vpnuser1"])
        self.assertEqual(after["openvpn_overrides"][1]["server_list"], "2")

        self.assertEqual(self.run_aggregate(**params)["diff"], diff)
        (_command, config) = self.php_command()
        self.assertEqual(config.findtext("openvpn/openvpn-server[vpnid='2']/tunnel_network"), "10.10.10.10/24")
        self.assertEqual(self.names("openvpn-client", root=config), [])
        self.assertEqual(self.names("openvpn-csc", "common_name", root=config), ["delvpnuser", "vpnuser1"])

    def test_diff_masks_stored_and_replacement_secrets(self):
        client = ET.fromstring(CLIENT)
        ET.SubElement(client, "shared_key").text = TLSKEY
        ET.SubElement(client, "auth_pass").text = "stored-vpn-password"
        ET.SubElement(client, "proxy_passwd").text = "stored-proxy-password"
        self.extra = [ET.tostring(client, encoding="unicode")]

        result = self.run_aggregate(
            aggregated_openvpn_servers=[dict(SERVER2, tls=OTHER_TLSKEY)],
            aggregated_openvpn_clients=[],
            purge_openvpn_clients=True,
            _ansible_diff=True,
        )
        diff = result["diff"]
        before, after = diff["before"], diff["after"]
        self.assertEqual(set(before), {"openvpn_servers", "openvpn_clients"})
        self.assertEqual(set(after), set(before))
        server_before, server_after = before["openvpn_servers"][1], after["openvpn_servers"][1]
        self.assertTrue(server_before["tls"].startswith(REDACTED))
        self.assertTrue(server_after["tls"].startswith(REDACTED))
        self.assertNotEqual(server_before["tls"], server_after["tls"])
        self.assertEqual({key for key in server_before if server_before[key] != server_after[key]}, {"tls"})
        for field in ("shared_key", "auth_pass", "proxy_passwd"):
            self.assertTrue(before["openvpn_clients"][0][field].startswith(REDACTED))
        serialized = json.dumps(diff)
        for secret in (TLSKEY, OTHER_TLSKEY, "stored-vpn-password", "stored-proxy-password"):
            self.assertNotIn(secret, serialized)

    def test_update_client_authentication(self):
        client = ET.fromstring(CLIENT)
        ET.SubElement(client, "auth_pass").text = "stored-vpn-password"
        self.extra = [ET.tostring(client, encoding="unicode")]
        params = dict(
            name="ovpnc3", ca="OpenVPN CA", server_addr="203.0.113.1", data_ciphers=["AES-256-GCM"], auth_user="vpn-user", auth_pass="new-vpn-password"
        )
        result = self.run_aggregate(aggregated_openvpn_clients=[params], _ansible_diff=True)
        diff = result["diff"]
        before, after = (diff[side]["openvpn_clients"][0] for side in ("before", "after"))
        self.assertTrue(before["auth_pass"].startswith(REDACTED))
        self.assertTrue(after["auth_pass"].startswith(REDACTED))
        self.assertNotEqual(before["auth_pass"], after["auth_pass"])
        for secret in ("stored-vpn-password", "new-vpn-password"):
            self.assertNotIn(secret, json.dumps(result))
        (command, config) = self.php_command()
        self.assertIn("openvpn_resync('client', $ovpn);", command)
        client = config.find("openvpn/openvpn-client[description='ovpnc3']")
        self.assertEqual(client.findtext("auth_user"), "vpn-user")
        self.assertEqual(client.findtext("auth_pass"), "new-vpn-password")

    def test_overrides(self):
        result = self.run_aggregate(aggregated_openvpn_overrides=[dict(name="vpnuser1", block=True)], purge_openvpn_overrides=True)
        self.assertEqual(
            result["result_openvpn_overrides"], ["create openvpn_override 'vpnuser1', common_name='vpnuser1'", "delete openvpn_override 'delvpnuser'"]
        )
        (command, config) = self.php_command()
        self.assertIn("openvpn_delete_csc(array('common_name' => 'delvpnuser', 'server_list' => '1'));", command)
        self.assertIn("if (in_array($csc['common_name'], array('vpnuser1'), true)) { openvpn_resync_csc($csc); }", command)
        self.assertNotIn("openvpn_resync(", command)
        self.assertEqual(self.names("openvpn-csc", "common_name", root=config), ["vpnuser1"])

    def test_override_netbios(self):
        overrides = [dict(OVERRIDE, netbios_enable=True, wins_server1="192.0.2.1"), dict(name="other", netbios_enable=False)]
        self.run_aggregate(aggregated_openvpn_overrides=overrides)
        self.assertEqual(self.names("openvpn-csc", "netbios_enable"), ["yes", ""])
        self.assertEqual(self.names("openvpn-csc", "wins_server1"), ["192.0.2.1", None])
        with set_module_args(dict(aggregated_openvpn_overrides=overrides)):
            self.changed(False)

    def test_purge_overrides_for_one_server(self):
        self.extra.extend(
            "<openvpn-csc><common_name>{0}</common_name><server_list>{1}</server_list></openvpn-csc>".format(name, servers)
            for name, servers in [("stale", "1"), ("other", "2"), ("shared", "1,2"), ("global", "")]
        )
        params = dict(aggregated_openvpn_overrides=[OVERRIDE], purge_openvpn_overrides=True, purge_openvpn_overrides_server="ovpns1")
        result = self.run_aggregate(**params)
        self.assertEqual(result["result_openvpn_overrides"], ["delete openvpn_override 'stale'"])
        (command, config) = self.php_command()
        self.assertIn("openvpn_delete_csc(array('common_name' => 'stale', 'server_list' => '1'));", command)
        self.assertEqual(self.names("openvpn-csc", "common_name", root=config), ["delvpnuser", "other", "shared", "global"])

        with set_module_args(params):
            result = self.changed(False)
        self.assertFalse(result["changed"], result)
        self.assertEqual(result["result_openvpn_overrides"], [])
        self.assertEqual(len(self.calls), 1)

    def test_purge_overrides_for_one_server_check_mode(self):
        result = self.run_aggregate(
            aggregated_openvpn_overrides=[], purge_openvpn_overrides=True, purge_openvpn_overrides_server=1, _ansible_check_mode=True, _ansible_diff=True
        )
        self.assertEqual(result["result_openvpn_overrides"], ["delete openvpn_override 'delvpnuser'"])
        self.assertEqual(self.calls, [])
        self.assertEqual(self.names("openvpn-csc", "common_name"), ["delvpnuser"])
        self.assertEqual([override["common_name"] for override in result["diff"]["before"]["openvpn_overrides"]], ["delvpnuser"])
        self.assertEqual(result["diff"]["after"], {"openvpn_overrides": []})

    def test_purge_overrides_unknown_server(self):
        with set_module_args(dict(aggregated_openvpn_overrides=[], purge_openvpn_overrides=True, purge_openvpn_overrides_server="unknown")):
            self.execute_module(failed=True, msg="Could not find openvpn server 'unknown'")
        self.assertEqual(self.calls, [])
        self.assertEqual(self.names("openvpn-csc", "common_name"), ["delvpnuser"])

    def test_absent_item(self):
        result = self.run_aggregate(aggregated_openvpn_overrides=[dict(name="delvpnuser", state="absent")])
        self.assertEqual(result["result_openvpn_overrides"], ["delete openvpn_override 'delvpnuser'"])
        (command, config) = self.php_command()
        self.assertIn("openvpn_delete_csc(array('common_name' => 'delvpnuser', 'server_list' => '1'));", command)

    def test_update_override_created_in_same_run(self):
        result = self.run_aggregate(aggregated_openvpn_overrides=[dict(name="vpnuser1", descr="Initial"), dict(name="vpnuser1", descr="Updated")])
        (_command, config) = self.php_command()
        self.assertEqual(self.names("openvpn-csc", "common_name", root=config), ["delvpnuser", "vpnuser1"])
        self.assertEqual(config.findtext("openvpn/openvpn-csc[common_name='vpnuser1']/description"), "Updated")
        self.assertEqual(
            result["result_openvpn_overrides"],
            ["create openvpn_override 'vpnuser1', common_name='vpnuser1'", "update openvpn_override 'vpnuser1' set "],
        )

    def test_recreate_override_deleted_in_same_run(self):
        result = self.run_aggregate(aggregated_openvpn_overrides=[dict(name="delvpnuser", state="absent"), dict(name="delvpnuser", descr="Replacement")])
        (_command, config) = self.php_command()
        self.assertEqual(self.names("openvpn-csc", "common_name", root=config), ["delvpnuser"])
        self.assertEqual(config.findtext("openvpn/openvpn-csc[common_name='delvpnuser']/description"), "Replacement")
        self.assertEqual(
            result["result_openvpn_overrides"],
            ["delete openvpn_override 'delvpnuser'", "create openvpn_override 'delvpnuser', common_name='delvpnuser'"],
        )
