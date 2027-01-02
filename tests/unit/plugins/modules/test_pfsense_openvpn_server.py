# Copyright: (c) 2022, Orion Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import base64
import xml.etree.ElementTree as ET

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.core.plugins.modules import pfsense_openvpn_server
from ansible_collections.pfsensible.core.plugins.module_utils.openvpn_netbios import OPENVPN_NETBIOS_FIELDS
from .pfsense_module import TestPFSenseModule, load_fixture
from ansible_collections.community.internal_test_tools.tests.unit.compat.mock import patch
from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import AnsibleExitJson, set_module_args

CERTIFICATE = (
    "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tDQpNSUlFQ0RDQ0F2Q2dBd0lCQWdJSUZqRk9oczFuTXpRd0RRWUpLb1pJaHZjTkFRRUxCUUF3WERFVE1CRUdBMVVFDQpBeE1LYjNCbGJuWndiaTFqWVRF"
    "TE1Ba0dBMVVFQmhNQ1ZWTXhFVEFQQmdOVkJBZ1RDRU52Ykc5eVlXUnZNUkF3DQpEZ1lEVlFRSEV3ZENiM1ZzWkdWeU1STXdFUVlEVlFRS0V3cHdabE5sYm5OcFlteGxNQjRYRFRJeU1ESXhOREExDQpN"
    "RGd6TVZvWERUTXlNREl4TWpBMU1EZ3pNVm93WERFVE1CRUdBMVVFQXhNS2IzQmxiblp3YmkxallURUxNQWtHDQpBMVVFQmhNQ1ZWTXhFVEFQQmdOVkJBZ1RDRU52Ykc5eVlXUnZNUkF3RGdZRFZRUUhF"
    "d2RDYjNWc1pHVnlNUk13DQpFUVlEVlFRS0V3cHdabE5sYm5OcFlteGxNSUlCSWpBTkJna3Foa2lHOXcwQkFRRUZBQU9DQVE4QU1JSUJDZ0tDDQpBUUVBbXN2aUpNRTFFVGVkNGZPdGJrSHBGM2Q5ZU0r"
    "NjQwOFhQbmE4dEpHZEJxM1VBQ3hFem9hQktSdDJ5MWN0DQo2elFEZTVGRjRBQXZ0VjF1Y1pwc2w1bzREUy9JR1NibjZkM1lNaytqOGpBUTNFbXpSOEdPb2huZ2YxUTlBWEM2DQpvaDRyQlA1c1g0WTh1"
    "WThrSjNZclg1cVRwRlk1S0hMVTFBb1BleVE3eXlNWkhMb2t0OW5jK0ZGWnd3VTdSQ0dTDQpjTkxaaVZ4Q1FRSzVwOGs5bUE4Ymd4bHFZa2YwbUF5Qk53OU1BZlBVY1VrcUY2UDBnV1BIbElySFovdWhn"
    "N2RVDQorMjJhb2NLVUVOaXY5bXFhK0I2Y1VnTFRGVDZzMFZTRXNYL2RBZWg2MllMZ2ZtWEpnNmROSFFJK01nNlNrZWxwDQprOVZSVGVqaUVUSUVWOEpnZHYyTjdSU201d0lEQVFBQm80SE5NSUhLTUIw"
    "R0ExVWREZ1FXQkJSazVvQS8wcWEyDQpLUHdnb1hKcUtNdCtBb0tKZ1RDQmpRWURWUjBqQklHRk1JR0NnQlJrNW9BLzBxYTJLUHdnb1hKcUtNdCtBb0tKDQpnYUZncEY0d1hERVRNQkVHQTFVRUF4TUti"
    "M0JsYm5ad2JpMWpZVEVMTUFrR0ExVUVCaE1DVlZNeEVUQVBCZ05WDQpCQWdUQ0VOdmJHOXlZV1J2TVJBd0RnWURWUVFIRXdkQ2IzVnNaR1Z5TVJNd0VRWURWUVFLRXdwd1psTmxibk5wDQpZbXhsZ2dn"
    "V01VNkd6V2N6TkRBTUJnTlZIUk1FQlRBREFRSC9NQXNHQTFVZER3UUVBd0lCQmpBTkJna3Foa2lHDQo5dzBCQVFzRkFBT0NBUUVBVUg5S0NkbUpkb0FKbFUwd0JKSFl4akxyS2xsUFk2T05ienI1SmJo"
    "Q002OUh4eFlODQpCa2lpbXd1N09mRmFGZkZDT25NSjhvcStKVGxjMG9vREoxM2xCdHRONkdybnZrUTNQMXdZYkNFTmJuaWxPYVVCDQpUSXJpSHl0TkRRYW91TmEvS1dzN0ZhdW9iY3RCbDF3OWF0b0ha"
    "c041b2VoVDNyQVR2MUNDQXRqcGFUSklmSlIzDQowSVFPWWtlNG9ZNkRrSXdIcDJ2UFBtb29HZ0l0YlR3M1UrRTQxWVplN3FDbUUvN3pMVFNaa0lNMmx4NnpENDZqDQpEZjRyZ044TVVMNnhpd09Mbzly"
    "QUp5ckRNM2JEeTJ1QjY0QkVzRFFMa2huUE92ZWtETjQ1NnV6TmpYS0E3VnE4DQpoMS9nekRaSURpK1dYQ1lBY2JnTGhaVkJxdG42MnVtRnBNUkl1dz09DQotLS0tLUVORCBDRVJUSUZJQ0FURS0tLS0t"
    "DQo="
)

TLSKEY = (
    "IwojIDIwNDggYml0IE9wZW5WUE4gc3RhdGljIGtleQojCi0tLS0tQkVHSU4gT3BlblZQTiBTdGF0aWMga2V5IFYxLS0tLS0KNjFiY2E4MDk0ZmM4YjA3ZTZlMjE3NzRmNTI0YTIyOWYKNGMzZGZhMDVjZ"
    "Tc2ODVlN2NkNDc1N2I0OGM3ZmMzZDcKYzQzMjhjYzBmMWQ4Yjc2OTk2MjVjNzAwYmVkNzNhNWYKY2RjMjYzMTY2YThlMzVmYTk4NGU0OWVkZDg5MDNkZmMKMDc1ZTQyY2ZlOTM5NzUwYzhmMjc1YTY3MT"
    "kzMGRmMzEKMDY2Mzk1MjM2ZWRkYWQ3NDc3YmVjZjJmNDgyNzBlMjUKODM1N2JlMGE1MGUzY2Y0ZjllZTEyZTdkMmM4YTY2YzEKODUwNjBlODM5ZWUyMzdjNTZkZmUzNjA4NjU0NDhhYzgKNjhmM2JhYWQ"
    "4ODNjNDU3NTdlZTVjMWQ4ZDk5ZjM4ZjcKZGNiZDAwZmI3Nzc2ZWFlYjQ1ZmQwOTBjNGNlYTNmMGMKMzgzNDE0ZTJlYmU4MWNiZGIxZmNlN2M2YmFhMDlkMWYKMTU4OGUzNGRkYzUxY2NjOTE5NDNjNTFh"
    "OTI2OTE3NWQKNzZiZjdhOWI1ZmM3NDAyNmE3MTVkNGVmODVkYzY2Y2UKMWE5MWQwNjNhODIwZDY4MTc0ODlmYjJkZjNmYzY2MmMKMmU2OWZiMzNiMzM5MjdjYjUyNThkZDQ4M2NkNDE0Y2QKMDJhZWE3Z"
    "jA3MmNhZmEwOTY5Yjg5NWVjYzNiYmExNGQKLS0tLS1FTkQgT3BlblZQTiBTdGF0aWMga2V5IFYxLS0tLS0K"
)

OTHER_TLSKEY = base64.b64encode(b"-----BEGIN OpenVPN Static key V1-----\n0123456789abcdef\n-----END OpenVPN Static key V1-----\n").decode()

REDACTED = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"


class TestPFSenseOpenVPNServerModule(TestPFSenseModule):
    module = pfsense_openvpn_server

    def __init__(self, *args, **kwargs):
        super(TestPFSenseOpenVPNServerModule, self).__init__(*args, **kwargs)
        self.config_file = "pfsense_openvpn_config.xml"
        self.pfmodule = pfsense_openvpn_server.PFSenseOpenVPNServerModule

    def setUp(self):
        """mocking up"""

        super(TestPFSenseOpenVPNServerModule, self).setUp()
        self.ovpns2_bind = None
        self.assigned = None

        self.mock_run_command = patch("ansible.module_utils.basic.AnsibleModule.run_command")
        self.run_command = self.mock_run_command.start()
        self.run_command.return_value = (0, base64.b64decode(TLSKEY.encode()).decode(), "")

        self.mock_php = patch("ansible_collections.pfsensible.core.plugins.module_utils.pfsense.PFSenseModule.php")
        self.php = self.mock_php.start()
        self.php.return_value = {"SHA256": "SHA256 (256-bit)"}

    def tearDown(self):
        """mocking down"""
        super(TestPFSenseOpenVPNServerModule, self).tearDown()

        self.run_command.stop()

    OVPNS2_BIND = "<interface>wan</interface>\n                        <ipaddr></ipaddr>\n"
    PROXYARP_VIP = (
        "<vip><mode>proxyarp</mode><interface>wan</interface><uniqid>testparp</uniqid><descr>Proxy ARP IP</descr>"
        "<type>single</type><subnet_bits>32</subnet_bits><subnet>198.51.100.7</subnet></vip></virtualip>"
    )
    GATEWAY_GROUP = "<gateways><gateway_group><name>WANGROUP</name><item>GW_WAN|1|address</item><trigger>down</trigger></gateway_group></gateways>"
    INTERFACE_MSG = (
        '"{0}" is not a valid interface for OpenVPN. Use an interface, a gateway group, any, lo0, '
        "or vip: followed by the description or the address of a virtual IP."
    )
    VIP_MSG = 'Cannot find virtual IP "{0}". OpenVPN can bind to IP alias and CARP virtual IPs.'

    def load_fixtures(self):
        """the fixture, with ovpns2's interface and ipaddr replaced when set, a proxy ARP VIP, a gateway group, LAN's description
        and, when set, opt1 assigned to an OpenVPN instance"""
        data = load_fixture(self.get_config_file())
        if self.ovpns2_bind is not None:
            self.assertIn(self.OVPNS2_BIND, data)
            data = data.replace(self.OVPNS2_BIND, self.ovpns2_bind)
        data = data.replace("</virtualip>", self.PROXYARP_VIP)
        data = data.replace("<gateways></gateways>", self.GATEWAY_GROUP)
        data = data.replace("<if>re1</if>", "<if>re1</if><descr>LAN</descr>")
        if self.assigned is not None:
            data = data.replace("</interfaces>", "<opt1><if>{0}</if><descr>VPN</descr></opt1></interfaces>".format(self.assigned))
        with open(self.tmp_file, "w") as config:
            config.write(data)

    def stored(self, name, field):
        """a field of a server, as config.xml holds it"""
        return ET.parse(self.tmp_file).getroot().find("openvpn/openvpn-server[description='{0}']".format(name)).findtext(field)

    def run_ovpns2(self, interface, changed):
        """ovpns2 as the fixture has it, on the given interface"""
        obj = dict(name="ovpns2", mode="p2p_tls", ca="OpenVPN CA", local_port=1195, tls=TLSKEY, tls_type="auth", interface=interface)
        with set_module_args(obj):
            return self.execute_module(changed=changed)

    def get_target_elt(self, obj, absent=False, module_result=None):
        """return target elt from XML"""
        root_elt = self.xml_result.getroot().find("openvpn")
        result = root_elt.findall("openvpn-server[description='{0}']".format(obj["name"]))
        if len(result) == 1:
            return result[0]
        elif len(result) > 1:
            self.fail("Found multiple OpenVPN servers for name {0}.".format(obj["name"]))
        else:
            return None

    @staticmethod
    def caref(descr):
        """return refid for ca"""
        if descr == "OpenVPN CA":
            return "6209e3cef1e81"
        return ""

    @staticmethod
    def crlref(descr):
        """return refid for crl"""
        if descr == "OpenVPN CRL":
            return "6209e3cef1e81"
        return None

    @staticmethod
    def certref(descr):
        """return refid for cert"""
        if descr == "OpenVPN CERT":
            return "6209e3cef1e81"
        return None

    def check_target_elt(self, obj, target_elt):
        """check XML definition of target elt"""

        # Use "generated" key
        if "shared_key" in obj and obj["shared_key"] == "generate":
            obj["shared_key"] = TLSKEY
        if "tls" in obj and obj["tls"] == "generate":
            obj["tls"] = TLSKEY
            obj["tls_type"] = "auth"

        self.check_param_equal(obj, target_elt, "name", xml_field="description")
        self.check_param_equal(obj, target_elt, "custom_options")
        self.check_param_equal(obj, target_elt, "mode", default="ptp_tls")
        if obj["mode"] == "server_tls_user":
            self.check_list_param_equal(obj, target_elt, "authmode")
        if obj["mode"] == "p2p_shared_key":
            self.check_param_equal(obj, target_elt, "shared_key")
        self.check_param_equal(obj, target_elt, "dev_mode", default="tun")
        self.check_param_bool(obj, target_elt, "disabled")
        self.check_param_equal(obj, target_elt, "interface", default="wan")
        self.check_param_equal(obj, target_elt, "local_port", default=1194)
        self.check_param_equal(obj, target_elt, "protocol", default="UDP4")
        if "tls" in obj["mode"]:
            self.check_param_equal(obj, target_elt, "tls")
            self.check_param_equal(obj, target_elt, "tls")
            self.check_param_equal(obj, target_elt, "tls_type")
            self.assert_xml_elt_equal(target_elt, "caref", self.caref(obj["ca"]))
            if "crl" in obj:
                self.assert_xml_elt_equal(target_elt, "crlref", self.crlref(obj["crl"]))
            if "cert" in obj:
                self.assert_xml_elt_equal(target_elt, "certref", self.certref(obj["cert"]))
            self.check_param_equal(obj, target_elt, "cert_depth", default=1)
        else:
            self.assert_not_find_xml_elt("tls")
            self.assert_not_find_xml_elt("tls_type")
        self.check_param_bool(obj, target_elt, "strictusercn")
        self.check_param_equal(obj, target_elt, "dh_length", default=2048)
        self.check_param_equal(obj, target_elt, "ecdh_curve", default="none")
        self.check_param_equal(obj, target_elt, "data_ciphers_fallback", default="AES-256-CBC")
        self.check_param_equal(obj, target_elt, "data_ciphers", default="AES-256-GCM,AES-128-GCM,CHACHA20-POLY1305")
        self.check_param_equal(obj, target_elt, "digest", default="SHA256")
        self.check_param_equal(obj, target_elt, "ecdh_curve", default="none")
        self.check_param_equal(obj, target_elt, "allow_compression", default="no")
        self.check_param_equal(obj, target_elt, "compression", default=None)
        self.check_param_bool(obj, target_elt, "compression_push", default=False, value_true="yes")
        self.check_param_equal(obj, target_elt, "ecdh_curve", default="none")
        self.check_param_equal(obj, target_elt, "tunnel_network")
        self.check_param_equal(obj, target_elt, "tunnel_networkv6")
        self.check_param_equal(obj, target_elt, "local_network")
        self.check_param_equal(obj, target_elt, "local_networkv6")
        self.check_param_equal(obj, target_elt, "remote_network")
        self.check_param_equal(obj, target_elt, "remote_networkv6")
        self.check_param_bool(obj, target_elt, "gwredir", default=False, value_true="yes")
        self.check_param_bool(obj, target_elt, "gwredir6", default=False, value_true="yes")
        self.check_param_equal(obj, target_elt, "maxclients")

    ##############
    # tests
    #
    def test_openvpn_server_create(self):
        """test creation of a new OpenVPN server"""
        obj = dict(name="ovpns3", mode="p2p_tls", ca="OpenVPN CA", local_port=1196)
        self.do_module_test(obj, command="create openvpn_server 'ovpns3', description='ovpns3'")

    def test_openvpn_server_rejects_ipv4_in_ipv6_tunnel_network(self):
        obj = dict(name="ovpns3", mode="p2p_tls", ca="OpenVPN CA", local_port=1196, tunnel_networkv6="192.0.2.0/24")
        self.do_module_test(obj, failed=True, msg="192.0.2.0/24 is not a valid IPv6 network")

    def test_openvpn_server_create_generate(self):
        """test creation of a new OpenVPN server"""
        obj = dict(name="ovpns3", mode="p2p_tls", ca="OpenVPN CA", local_port=1196, tls="generate")
        self.do_module_test(obj, command="create openvpn_server 'ovpns3', description='ovpns3'")

    def test_server_auth_flags_and_device_change(self):
        params = dict(name="ovpns4", mode="server_tls_user", ca="OpenVPN CA", cert="webConfigurator default (62083679cd3d4)", local_port=1197)
        path = "openvpn/openvpn-server[description='ovpns4']"
        with set_module_args(dict(params, strictusercn=True, remote_cert_tls=True, dev_mode="tap")):
            result = self.execute_module(changed=True)
            self.changed(False)
        server = ET.parse(self.tmp_file).find(path)
        self.assertEqual(server.findtext("strictusercn"), "yes")
        self.assertEqual(server.findtext("remote_cert_tls"), "")
        self.assertNotIn("openvpn_delete(", self.phpshell.call_args[0][0])
        self.phpshell.reset_mock()
        with set_module_args(dict(params, strictusercn=False, remote_cert_tls=False, _ansible_check_mode=True)):
            self.changed(True)
            self.phpshell.assert_not_called()
            self.assertEqual(ET.parse(self.tmp_file).find(path).findtext("strictusercn"), "yes")
        with set_module_args(dict(params, strictusercn=False, remote_cert_tls=False)):
            self.changed(True)
            self.changed(False)
        server = ET.parse(self.tmp_file).find(path)
        self.assertEqual(server.findtext("strictusercn"), "")
        self.assertIsNone(server.find("remote_cert_tls"))
        self.phpshell.assert_called_once()
        cmd = self.phpshell.call_args[0][0]
        delete = "openvpn_delete('server', array('vpnid' => '{0}'));".format(result["vpnid"])
        self.assertLess(cmd.index(delete), cmd.index("openvpn_resync("))
        self.assertLess(cmd.index("openvpn_resync_csc_all()"), cmd.index("services_unbound_configure(false)"))

    def test_openvpn_server_user_mode_keeps_ca_and_cert(self):
        """mode=server_user needs a CA, a certificate and DH parameters as well"""
        obj = dict(
            name="ovpns4",
            mode="server_user",
            ca="OpenVPN CA",
            cert="webConfigurator default (62083679cd3d4)",
            local_port=1197,
        )
        with set_module_args(obj):
            result = self.execute_module(changed=True)
        after = result["diff"]["after"]
        self.assertIn("caref", after)
        self.assertIn("certref", after)
        self.assertIn("dh_length", after)
        self.assertIn("ecdh_curve", after)

    def test_openvpn_server_bind_to_vip_description(self):
        obj = dict(name="ovpns3", mode="p2p_tls", ca="OpenVPN CA", local_port=1196, interface="Backup WAN IP")
        with set_module_args(obj):
            result = self.execute_module(changed=True)
        # Stored as the web GUI does: openvpn.inc binds to ipaddr
        self.assertEqual(result["diff"]["after"]["interface"], "_viptestcarp")
        self.assertEqual(result["diff"]["after"]["ipaddr"], "192.0.2.10")

    def test_openvpn_server_bind_to_vip_id(self):
        obj = dict(name="ovpns3", mode="p2p_tls", ca="OpenVPN CA", local_port=1196, interface="_viptestcarp")
        with set_module_args(obj):
            result = self.execute_module(changed=True)
        self.assertEqual(result["diff"]["after"]["interface"], "_viptestcarp")
        self.assertEqual(result["diff"]["after"]["ipaddr"], "192.0.2.10")

    def test_openvpn_server_move_off_vip(self):
        obj = dict(name="ovpns3", mode="p2p_tls", ca="OpenVPN CA", local_port=1196, interface="Backup WAN IP")
        with set_module_args(obj):
            self.execute_module(changed=True)
            self.changed(False)
        obj["interface"] = "wan"
        with set_module_args(obj):
            result = self.changed(True)
            self.changed(False)
        self.assertEqual(result["diff"]["after"]["interface"], "wan")
        self.assertEqual(result["diff"]["after"]["ipaddr"], "")

    def test_openvpn_server_bind_to_vip_prefix(self):
        """vip: and a VIP's description or address, as pfsense_ipsec takes it"""
        for interface in ("vip:Backup WAN IP", "vip:192.0.2.10", "VIP:192.0.2.10"):
            with self.subTest(interface=interface):
                obj = dict(name="ovpns3", mode="p2p_tls", ca="OpenVPN CA", local_port=1196, interface=interface)
                with set_module_args(obj):
                    result = self.execute_module(changed=True)
                    self.changed(False)
                self.assertEqual(result["diff"]["after"]["interface"], "_viptestcarp")
                self.assertEqual(result["diff"]["after"]["ipaddr"], "192.0.2.10")

    def test_openvpn_server_bind_to_interface(self):
        """an interface, a gateway group, any and lo0 are stored as given, an interface description as the interface"""
        for interface, stored in (("lan", "lan"), ("LAN", "lan"), ("WANGROUP", "WANGROUP"), ("any", "any"), ("lo0", "lo0")):
            with self.subTest(interface=interface):
                obj = dict(name="ovpns3", mode="p2p_tls", ca="OpenVPN CA", local_port=1196, interface=interface)
                with set_module_args(obj):
                    result = self.execute_module(changed=True)
                    self.changed(False)
                self.assertEqual(result["diff"]["after"]["interface"], stored)
                self.assertNotIn("ipaddr", result["diff"]["after"])

    def test_openvpn_server_invalid_interface(self):
        """what the web GUI does not offer fails, and config.xml is left as it is"""
        for interface, error in (
            ("wan2", self.INTERFACE_MSG.format("wan2")),
            ("Renamed VIP", self.INTERFACE_MSG.format("Renamed VIP")),
            ("192.0.2.10", self.INTERFACE_MSG.format("192.0.2.10")),
            ("", self.INTERFACE_MSG.format("")),
            ("vip:Renamed VIP", self.VIP_MSG.format("Renamed VIP")),
            ("vip:198.51.100.7", self.VIP_MSG.format("198.51.100.7")),
            ("_vipnone", self.VIP_MSG.format("_vipnone")),
            ("_viptestcarp|192.0.2.99", self.VIP_MSG.format("_viptestcarp|192.0.2.99")),
        ):
            with self.subTest(interface=interface):
                obj = dict(name="ovpns3", mode="p2p_tls", ca="OpenVPN CA", local_port=1196, interface=interface)
                self.do_module_test(obj, failed=True, msg=error)

    def test_openvpn_server_gui_vip_unchanged(self):
        """an instance the web GUI bound to a VIP, given by description, address, uniqid or selector form"""
        self.ovpns2_bind = "<interface>_viptestcarp</interface>\n                        <ipaddr>192.0.2.10</ipaddr>\n"
        for interface in ("Backup WAN IP", "vip:Backup WAN IP", "vip:192.0.2.10", "_viptestcarp", "_viptestcarp|192.0.2.10"):
            self.run_ovpns2(interface, False)

    def test_openvpn_server_single_value_vip_fixed(self):
        """an instance stored as one interface value "_vip<uniqid>|<address>" gets the web GUI's form"""
        self.ovpns2_bind = "<interface>_viptestcarp|192.0.2.10</interface>\n                        <ipaddr></ipaddr>\n"
        result = self.run_ovpns2("Backup WAN IP", True)
        self.assertEqual(result["diff"]["after"]["interface"], "_viptestcarp")
        self.assertEqual(result["diff"]["after"]["ipaddr"], "192.0.2.10")

    def test_openvpn_server_vip_port_conflict(self):
        """the port check sees an instance the web GUI bound to the same VIP"""
        self.ovpns2_bind = "<interface>_viptestcarp</interface>\n                        <ipaddr>192.0.2.10</ipaddr>\n"
        obj = dict(name="ovpns3", mode="p2p_tls", ca="OpenVPN CA", local_port=1195, interface="Backup WAN IP")
        self.do_module_test(obj, failed=True, msg="The specified local_port (1195) is in use by vpn ID 2")

    def test_openvpn_server_disable(self):
        """disabled, stored as the web GUI does, then enabled"""
        obj = dict(name="ovpns3", mode="p2p_tls", ca="OpenVPN CA", local_port=1196, disable=True)
        with set_module_args(obj):
            self.execute_module(changed=True)
            self.changed(False)
        self.assertEqual(self.stored("ovpns3", "disable"), "")
        obj["disable"] = False
        with set_module_args(obj):
            self.changed(True)
            self.changed(False)
        self.assertIsNone(self.stored("ovpns3", "disable"))

    def test_openvpn_server_disabled_kept(self):
        """a server disabled by the web GUI, or by an earlier version, is left as it is"""
        for disable in ("<disable></disable>", "<disable>yes</disable>"):
            with self.subTest(disable=disable):
                self.ovpns2_bind = self.OVPNS2_BIND + "                        " + disable + "\n"
                obj = dict(name="ovpns2", mode="p2p_tls", ca="OpenVPN CA", local_port=1195, tls=TLSKEY, tls_type="auth", disable=True)
                with set_module_args(obj):
                    self.execute_module(changed=False)

    def test_openvpn_server_disable_assigned(self):
        """a server whose interface is assigned cannot be disabled, as in the web GUI"""
        self.assigned = "ovpns2"
        obj = dict(name="ovpns2", mode="p2p_tls", ca="OpenVPN CA", local_port=1195, tls=TLSKEY, tls_type="auth", disable=True)
        self.do_module_test(
            obj, failed=True, msg="Cannot disable the OpenVPN instance while the interface ovpns2 is assigned. Remove the interface assignment first."
        )
        # Disabled already: nothing to refuse
        self.ovpns2_bind = self.OVPNS2_BIND + "                        <disable></disable>\n"
        with set_module_args(obj):
            self.execute_module(changed=False)

    def test_openvpn_server_port_of_disabled(self):
        """the port check skips a disabled instance, as the web GUI does"""
        self.ovpns2_bind = self.OVPNS2_BIND + "                        <disable></disable>\n"
        obj = dict(name="ovpns3", mode="p2p_tls", ca="OpenVPN CA", local_port=1195)
        with set_module_args(obj):
            self.execute_module(changed=True)

    def test_openvpn_server_proxyarp_vip_invalid(self):
        """the web GUI does not offer proxy ARP VIPs to OpenVPN"""
        for interface, error in (
            ("_viptestparp", self.VIP_MSG.format("_viptestparp")),
            ("vip:Proxy ARP IP", self.VIP_MSG.format("Proxy ARP IP")),
            ("Proxy ARP IP", self.INTERFACE_MSG.format("Proxy ARP IP")),
        ):
            with self.subTest(interface=interface):
                obj = dict(name="ovpns3", mode="p2p_tls", ca="OpenVPN CA", local_port=1196, interface=interface)
                self.do_module_test(obj, failed=True, msg=error)

    def test_openvpn_server_delete(self):
        """test deletion of a OpenVPN server"""
        obj = dict(name="ovpns2")
        self.do_module_test(obj, command="delete openvpn_server 'ovpns2'", delete=True)

    def test_openvpn_server_keys_no_log(self):
        """Ansible hides the keys given to the task"""
        self.assertTrue(pfsense_openvpn_server.OPENVPN_SERVER_ARGUMENT_SPEC["tls"]["no_log"])
        self.assertTrue(pfsense_openvpn_server.OPENVPN_SERVER_ARGUMENT_SPEC["shared_key"]["no_log"])

    def test_openvpn_server_diff_hides_keys(self):
        """the diff hides the stored keys: the one replaced, the one given base64 encoded, and the shared key"""
        obj = dict(name="ovpns2", mode="p2p_tls", ca="OpenVPN CA", local_port=1195, tls=OTHER_TLSKEY, tls_type="auth")
        with set_module_args(obj):
            result = self.execute_module(changed=True)
        self.assertEqual(result["diff"]["before"]["tls"], REDACTED)
        self.assertEqual(result["diff"]["after"]["tls"], REDACTED)
        self.assertEqual(self.stored("ovpns2", "tls"), OTHER_TLSKEY)

        obj = dict(name="ovpns3", mode="p2p_shared_key", shared_key=TLSKEY, local_port=1196)
        with set_module_args(obj):
            result = self.execute_module(changed=True)
            self.assertEqual(result["diff"]["after"]["shared_key"], REDACTED)
            result = self.changed(False)
        self.assertEqual(result["diff"]["before"]["shared_key"], REDACTED)
        self.assertEqual(result["diff"]["after"]["shared_key"], REDACTED)

        with set_module_args(dict(name="ovpns2", state="absent")):
            result = self.execute_module(changed=True)
        self.assertEqual(result["diff"]["before"]["tls"], REDACTED)

    def test_key_generation_failed_without_stderr(self):
        self.load_fixtures()
        self.run_command.return_value = (5, "incomplete key", "")
        with set_module_args(dict(name="ovpns3", mode="p2p_tls", ca="OpenVPN CA", local_port=1196, tls="generate")):
            result = self.failed()
        self.assertEqual(result["rc"], 5)
        self.assertNotIn("incomplete key", repr(result))
        self.assertFalse(self.load_xml_result())
        self.phpshell.assert_not_called()

    def test_openvpn_server_generated_key_returned(self):
        """a generated key is returned, and hidden in the diff, even with a warning"""
        self.run_command.return_value = (0, base64.b64decode(TLSKEY).decode(), "deprecation warning")
        obj = dict(name="ovpns3", mode="p2p_tls", ca="OpenVPN CA", local_port=1196, tls="generate")
        with set_module_args(obj):
            result = self.execute_module(changed=True)
        self.assertEqual(result["tls"], TLSKEY)
        self.assertEqual(result["diff"]["after"]["tls"], REDACTED)
        self.assertEqual(self.stored("ovpns3", "tls"), TLSKEY)

    def test_openvpn_server_invalid_key_not_shown(self):
        """the message for a key that is not recognized does not show the key"""
        obj = dict(name="ovpns3", mode="p2p_tls", ca="OpenVPN CA", local_port=1196, tls=base64.b64encode(b"not a key").decode())
        self.do_module_test(obj, failed=True, msg="Could not recognize tls key format")

    def test_openvpn_server_module_args_keep_key(self):
        """a key given as text is encoded on a copy: the module arguments, which Ansible hides, keep it as given"""
        key = base64.b64decode(OTHER_TLSKEY).decode()
        module_args = {}

        def exit_json(module, **kwargs):
            module_args.update(module.params)
            raise AnsibleExitJson(kwargs)

        for param, mode in (("tls", "p2p_tls"), ("shared_key", "p2p_shared_key")):
            obj = {"name": "ovpns3", "mode": mode, "ca": "OpenVPN CA", "local_port": 1196, param: key}
            with self.subTest(param=param), set_module_args(obj), patch.object(AnsibleModule, "exit_json", exit_json):
                self.execute_module(changed=True)
                self.assertEqual(module_args[param], key)
                self.assertEqual(base64.b64decode(self.stored("ovpns3", param)), key.replace("\n", "\r\n").encode())

    def test_openvpn_server_update_noop(self):
        """test not updating a OpenVPN server"""
        obj = dict(name="ovpns2", mode="p2p_tls", ca="OpenVPN CA", local_port=1195, tls=TLSKEY, tls_type="auth")
        self.do_module_test(obj, changed=False)

    def test_openvpn_server_update_network(self):
        """test updating network of a OpenVPN server"""
        obj = dict(name="ovpns2", mode="p2p_tls", ca="OpenVPN CA", local_port=1195, tls=TLSKEY, tls_type="auth", tunnel_network="10.10.10.10/24")
        self.do_module_test(obj, command="update openvpn_server 'ovpns2' set ")

    def run_ovpns2_with(self, changed, **params):
        """ovpns2 as the fixture has it, with more parameters; a change is run a second time, which changes nothing"""
        obj = dict(name="ovpns2", mode="p2p_tls", ca="OpenVPN CA", local_port=1195, tls=TLSKEY, tls_type="auth", **params)
        with set_module_args(obj):
            result = self.execute_module(changed=changed)
            if changed:
                self.changed(False)
        return result

    def fail_ovpns2_with(self, msg, **params):
        """ovpns2 as the fixture has it, with more parameters that fail"""
        obj = dict(name="ovpns2", mode="p2p_tls", ca="OpenVPN CA", local_port=1195, tls=TLSKEY, tls_type="auth", **params)
        self.do_module_test(obj, failed=True, msg=msg)

    def test_openvpn_server_duplicate_cn(self):
        """duplicate_cn is stored as an empty element, as the web GUI does, with the connection limit"""
        obj = dict(name="ovpns3", mode="server_tls", ca="OpenVPN CA", local_port=1196, duplicate_cn=True, connlimit=2)
        with set_module_args(obj):
            result = self.execute_module(changed=True)
            self.changed(False)
        self.assertEqual(result["diff"]["after"]["duplicate_cn"], "")
        self.assertEqual(self.stored("ovpns3", "duplicate_cn"), "")
        self.assertEqual(self.stored("ovpns3", "connlimit"), "2")

        # Disabled: the element is removed, and the limit, which openvpn.inc then ignores, is left as it is
        del obj["connlimit"]
        obj["duplicate_cn"] = False
        with set_module_args(obj):
            self.changed(True)
            self.changed(False)
        self.assertIsNone(self.stored("ovpns3", "duplicate_cn"))
        self.assertEqual(self.stored("ovpns3", "connlimit"), "2")

    def test_openvpn_server_duplicate_cn_unchanged(self):
        """a duplicate connection setting of the web GUI is left as it is when the options are not given"""
        self.ovpns2_bind = self.OVPNS2_BIND + "                        <duplicate_cn></duplicate_cn>\n                        <connlimit></connlimit>\n"
        self.run_ovpns2_with(False)
        self.run_ovpns2_with(False, duplicate_cn=True)
        self.run_ovpns2_with(True, duplicate_cn=False)
        self.assertIsNone(self.stored("ovpns2", "duplicate_cn"))

    def test_openvpn_server_connlimit_invalid(self):
        """the limit needs duplicate_cn, as in the web GUI, and cannot be negative"""
        self.fail_ovpns2_with("connlimit requires duplicate_cn.", connlimit=2)
        self.fail_ovpns2_with("connlimit requires duplicate_cn.", connlimit=2, duplicate_cn=False)
        self.fail_ovpns2_with("connlimit must be 0 or more.", connlimit=-1, duplicate_cn=True)

    def test_openvpn_server_netbios_enable(self):
        """the NetBIOS options are stored as the web GUI does: node type by number, both servers of a list"""
        result = self.run_ovpns2_with(True, netbios_enable=True, netbios_ntype="h-node", netbios_scope="corp", wins_server1="10.0.0.1")
        after = result["diff"]["after"]
        self.assertEqual(
            [after.get(field) for field in ("netbios_enable", "netbios_ntype", "netbios_scope", "wins_server1", "wins_server2")],
            ["yes", "8", "corp", "10.0.0.1", ""],
        )
        self.assertNotIn("nbdd_server1", after)
        self.assertNotIn("nbdd_server2", after)

        # Options that are not given are cleared
        result = self.run_ovpns2_with(True, netbios_enable=True, nbdd_server2="2001:db8::1")
        after = result["diff"]["after"]
        self.assertEqual(
            [after.get(field) for field in ("netbios_enable", "netbios_ntype", "netbios_scope", "nbdd_server1", "nbdd_server2")],
            ["yes", "0", "", "", "2001:db8::1"],
        )
        self.assertNotIn("wins_server1", after)
        self.assertNotIn("wins_server2", after)

    def test_openvpn_server_netbios_disable(self):
        """disabling NetBIOS keeps an empty netbios_enable, as the web GUI does, and removes the NetBIOS options"""
        self.ovpns2_bind = self.OVPNS2_BIND + "                        <wins_server1>10.0.0.1</wins_server1>\n"
        result = self.run_ovpns2_with(True, netbios_enable=False)
        self.assertEqual(result["diff"]["before"]["netbios_ntype"], "0")
        self.assertEqual(result["diff"]["after"]["netbios_enable"], "")
        for field in OPENVPN_NETBIOS_FIELDS:
            self.assertNotIn(field, result["diff"]["after"])

        # A server with NetBIOS enabled
        obj = dict(name="ovpns3", mode="server_tls", ca="OpenVPN CA", local_port=1196, netbios_enable=True, netbios_ntype="b-node")
        with set_module_args(obj):
            self.execute_module(changed=True)
        self.assertEqual(self.stored("ovpns3", "netbios_enable"), "yes")
        self.assertEqual(self.stored("ovpns3", "netbios_ntype"), "1")
        obj = dict(name="ovpns3", mode="server_tls", ca="OpenVPN CA", local_port=1196, netbios_enable=False)
        with set_module_args(obj):
            self.changed(True)
            self.changed(False)
        self.assertEqual(self.stored("ovpns3", "netbios_enable"), "")
        self.assertIsNone(self.stored("ovpns3", "netbios_ntype"))

    def test_openvpn_server_netbios_unchanged(self):
        """the NetBIOS settings are left as they are when netbios_enable is not given"""
        self.ovpns2_bind = self.OVPNS2_BIND + "                        <wins_server1>10.0.0.1</wins_server1>\n"
        self.run_ovpns2_with(False)
        self.assertEqual(self.stored("ovpns2", "wins_server1"), "10.0.0.1")

    def test_openvpn_server_netbios_invalid(self):
        """the NetBIOS options need netbios_enable, and the servers must be IP addresses, as in the web GUI"""
        self.fail_ovpns2_with("netbios_ntype requires netbios_enable.", netbios_ntype="b-node")
        self.fail_ovpns2_with("netbios_scope, wins_server1 requires netbios_enable.", netbios_enable=False, netbios_scope="corp", wins_server1="10.0.0.1")
        self.fail_ovpns2_with("wins_server2 must be an IP address.", netbios_enable=True, wins_server2="wins.example.com")
        self.fail_ovpns2_with("nbdd_server1 must be an IP address.", netbios_enable=True, nbdd_server1="10.0.0.256")
        # Empty values are not settings
        self.run_ovpns2_with(True, netbios_enable=False, netbios_scope="", wins_server1="")

    def test_openvpn_server_engine_removed(self):
        """from pfSense CE 2.8.0 and Plus 24.03, the obsolete engine field is removed when a server is updated"""
        for version, removed in (("2.8.0", True), ("2.8.1", True), ("24.03", True), ("26.07", True), ("2.7.2", False), ("23.09.1", False)):
            with self.subTest(version=version):
                self.get_version.return_value = version
                # On older versions, the server is left unchanged
                result = self.run_ovpns2_with(removed)
                if removed:
                    self.assertEqual(result["diff"]["before"]["engine"], "none")
                    self.assertEqual(result["diff"]["after"], {key: value for key, value in result["diff"]["before"].items() if key != "engine"})

    ##############
    # misc
    #
    def test_create_openvpn_server_duplicate_port(self):
        """test creation of a new OpenVPN server with duplicate port"""
        obj = dict(name="ovpns3", mode="p2p_tls", ca="OpenVPN CA")
        self.do_module_test(obj, failed=True, msg="The specified local_port (1194) is in use by vpn ID 1")

    def test_create_openvpn_server_invalid_certificate(self):
        """test creation of a new OpenVPN server with invalid certificate"""
        obj = dict(name="ovpns2", mode="p2p_tls", ca="OpenVPN CA", cert="blah")
        self.do_module_test(obj, failed=True, msg="blah is not a valid certificate")

    def test_delete_nonexistent_openvpn_server(self):
        """test deletion of an nonexistent OpenVPN server"""
        obj = dict(name="novpn")
        self.do_module_test(obj, commmand=None, state="absent", changed=False)
