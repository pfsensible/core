# Copyright: (c) 2026, Romain Tiennot
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import os
import xml.etree.ElementTree as ET

from parameterized import parameterized

from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args
from ansible_collections.pfsensible.core.plugins.modules import pfsense_dhcp_ha
from .pfsense_module import TestPFSenseModule


CERTS = (
    "<cert><refid>6a1b2c3d4e5f6</refid><descr>DHCP HA</descr><crt>Y3J0</crt><prv>cHJ2</prv></cert>"
    "<cert><refid>6a1b2c3d4e5f7</refid><descr>DHCP HA client</descr><crt>Y3J0</crt><prv>cHJ2</prv></cert>"
    "<cert><refid>6a1b2c3d4e5f8</refid><descr>No key</descr><crt>Y3J0</crt></cert>"
)
# pfSense allows several certificates with the same description
SHARED_CERTS = (
    "<cert><refid>6a1b2c3d4e5f9</refid><descr>DHCP HA shared</descr><crt>Y3J0</crt><prv>cHJ2</prv></cert>"
    "<cert><refid>6a1b2c3d4e5fa</refid><descr>DHCP HA shared</descr><crt>Y3J0</crt><prv>cHJ2</prv></cert>"
)

PRIMARY = dict(enable=True, role="primary", localip="192.168.4.1", remotename="fw2", remoteip="192.168.4.2")
STORED_PRIMARY = dict(enable="", role="primary", localip="192.168.4.1", remotename="fw2", remoteip="192.168.4.2")

# What the configuration sync of the primary leaves on the secondary
SYNCED = "<ha><enable></enable><role>standby</role><localip>192.168.4.2</localip><remoteip>192.168.4.1</remoteip><remotename>fw1</remotename></ha>"
SYNCED_TLS = (
    "<ha><enable></enable><role>primary</role><localip>192.168.4.1</localip><remoteip>192.168.4.2</remoteip><remotename>fw2</remotename>"
    "<tls></tls><scertref>6a1b2c3d4e5f6</scertref><mutualtls></mutualtls><ccertref>6a1b2c3d4e5f7</ccertref></ha>"
)


class TestPFSenseDHCPHAModule(TestPFSenseModule):
    module = pfsense_dhcp_ha

    def setUp(self):
        super(TestPFSenseDHCPHAModule, self).setUp()
        self.write_config()

    def write_config(self, kea="", kea6="", certs=CERTS):
        with open(self.tmp_file, "w") as config:
            config.write(
                "<pfsense><version>24.0</version><system><hostname>fw1</hostname></system>{0}<kea>{1}</kea><kea6>{2}</kea6></pfsense>".format(certs, kea, kea6)
            )

    def run_module(self, changed=False, **params):
        with set_module_args(params):
            return self.changed(changed)

    def stored(self, root="kea"):
        ha = ET.parse(self.tmp_file).find(root + "/ha")
        return None if ha is None else {child.tag: child.text or "" for child in ha}

    def test_primary_and_repeat(self):
        params = dict(PRIMARY, tls=True, scert="DHCP HA")
        result = self.run_module(changed=True, **params)
        self.assertEqual(self.stored(), dict(STORED_PRIMARY, tls="", scertref="6a1b2c3d4e5f6"))
        self.assertEqual(
            result["commands"],
            ["update dhcp_ha kea set enable=True, role='primary', localip='192.168.4.1', remotename='fw2', remoteip='192.168.4.2', tls=True, scert='DHCP HA'"],
        )
        self.assertIn('services_dhcpd_configure("inet");', self.phpshell.call_args[0][0])
        self.assertEqual(self.run_module(**params)["commands"], [])

    def test_secondary_certificate(self):
        self.write_config(kea=SYNCED)
        result = self.run_module(changed=True, tls=True, scert="DHCP HA")
        self.assertEqual(result["commands"], ["update dhcp_ha kea set tls=True, scert='DHCP HA'"])
        self.assertEqual(
            self.stored(), dict(enable="", role="standby", localip="192.168.4.2", remoteip="192.168.4.1", remotename="fw1", tls="", scertref="6a1b2c3d4e5f6")
        )

    def test_change_certificate(self):
        self.write_config(kea=SYNCED_TLS)
        result = self.run_module(changed=True, scert="DHCP HA client", _ansible_diff=True)
        self.assertEqual(result["commands"], ["update dhcp_ha kea set scert='DHCP HA client'"])
        self.assertEqual(result["diff"]["before"]["scertref"], "6a1b2c3d4e5f6")
        self.assertEqual(result["diff"]["after"]["scertref"], "6a1b2c3d4e5f7")

    def test_certificates_by_refid(self):
        """a refid that is no description chooses the certificate, shown by its description in the commands"""
        self.write_config(kea=SYNCED_TLS)
        result = self.run_module(changed=True, scert="6a1b2c3d4e5f7", ccert="6a1b2c3d4e5f6")
        self.assertEqual(result["commands"], ["update dhcp_ha kea set scert='DHCP HA client', ccert='DHCP HA'"])
        self.assertEqual(self.stored(), dict(STORED_PRIMARY, tls="", scertref="6a1b2c3d4e5f7", mutualtls="", ccertref="6a1b2c3d4e5f6"))
        self.run_module(scert="DHCP HA client", ccert="DHCP HA")

    @parameterized.expand([("scert", dict(tls=True)), ("ccert", dict(tls=True, scert="DHCP HA", mutualtls=True))])
    def test_shared_description(self, param, params):
        self.write_config(certs=CERTS + SHARED_CERTS)
        with set_module_args(dict(params, **{param: "DHCP HA shared"})):
            msg = "Found multiple certificates with description 'DHCP HA shared'. Set {0} to the refid of the one to use.".format(param)
            self.assertEqual(self.failed()["msg"], msg)
        self.assertFalse(os.path.exists(self.backup_file))

    def test_shared_description_by_refid(self):
        """the refid chooses between certificates with the same description, and the commands show it"""
        self.write_config(kea=SYNCED_TLS, certs=CERTS + SHARED_CERTS)
        result = self.run_module(changed=True, scert="6a1b2c3d4e5f9")
        self.assertEqual(result["commands"], ["update dhcp_ha kea set scert='6a1b2c3d4e5f9'"])
        result = self.run_module(changed=True, scert="6a1b2c3d4e5fa")
        self.assertEqual(result["commands"], ["update dhcp_ha kea set scert='6a1b2c3d4e5fa'"])
        self.assertEqual(self.stored()["scertref"], "6a1b2c3d4e5fa")
        self.run_module(scert="6a1b2c3d4e5fa")

    def test_certificate_description_with_quote(self):
        """a stored certificate whose description has a quote still shows by its description in the commands"""
        # the user manager page of pfSense takes any description for the certificate of a new user
        self.write_config(kea=SYNCED_TLS, certs=CERTS.replace("<descr>DHCP HA</descr>", "<descr>Bob's DHCP HA</descr>"))
        result = self.run_module(changed=True, remotename="fw3")
        self.assertEqual(result["commands"], ["update dhcp_ha kea set remotename='fw3'"])
        result = self.run_module(changed=True, scert="6a1b2c3d4e5f7", ccert="6a1b2c3d4e5f6")
        self.assertEqual(result["commands"], ["update dhcp_ha kea set scert='DHCP HA client', ccert='Bob\\'s DHCP HA'"])
        self.run_module(scert="6a1b2c3d4e5f7", ccert="6a1b2c3d4e5f6")

    def test_certificate_without_description(self):
        """a certificate without a description shows by its refid in the commands"""
        self.write_config(kea=SYNCED_TLS, certs=CERTS + "<cert><refid>6a1b2c3d4e5fb</refid><descr></descr><crt>Y3J0</crt><prv>cHJ2</prv></cert>")
        result = self.run_module(changed=True, scert="6a1b2c3d4e5fb")
        self.assertEqual(result["commands"], ["update dhcp_ha kea set scert='6a1b2c3d4e5fb'"])
        self.run_module(scert="6a1b2c3d4e5fb")

    def test_disable_removes_role(self):
        self.write_config(kea=SYNCED)
        result = self.run_module(changed=True, enable=False)
        self.assertEqual(result["commands"], ["update dhcp_ha kea set enable=False, role=none"])
        self.assertEqual(self.stored(), dict(localip="192.168.4.2", remoteip="192.168.4.1", remotename="fw1"))
        self.run_module(enable=False)

    def test_tls_off_removes_certificates(self):
        self.write_config(kea=SYNCED_TLS)
        result = self.run_module(changed=True, tls=False)
        self.assertEqual(result["commands"], ["update dhcp_ha kea set tls=False, scert=none, mutualtls=False, ccert=none"])
        self.assertEqual(self.stored(), STORED_PRIMARY)

    def test_mutualtls_off_removes_client_certificate(self):
        self.write_config(kea=SYNCED_TLS)
        self.run_module(changed=True, mutualtls=False)
        self.assertEqual(self.stored(), dict(STORED_PRIMARY, tls="", scertref="6a1b2c3d4e5f6"))

    def test_mutualtls(self):
        self.run_module(changed=True, mutualtls=True, ccert="DHCP HA client", tls=True, scert="DHCP HA", **PRIMARY)
        self.assertEqual(self.stored(), dict(STORED_PRIMARY, tls="", scertref="6a1b2c3d4e5f6", mutualtls="", ccertref="6a1b2c3d4e5f7"))

    def test_timers_and_ports(self):
        self.write_config(kea=SYNCED)
        result = self.run_module(changed=True, localport=8766, remoteport=8766, heartbeatdelay=5000, maxunackedclients=2)
        self.assertEqual(result["commands"], ["update dhcp_ha kea set localport='8766', remoteport='8766', heartbeatdelay='5000', maxunackedclients='2'"])
        self.assertEqual(self.stored()["heartbeatdelay"], "5000")
        self.run_module(localport="8766", remoteport=" 8766", heartbeatdelay="05000", maxunackedclients=2)

    def test_zero_is_kept(self):
        self.write_config(kea=SYNCED)
        self.run_module(changed=True, maxunackedclients=0, maxrejectedleaseupdates="0")
        self.assertEqual(self.stored()["maxunackedclients"], "0")
        self.assertEqual(self.stored()["maxrejectedleaseupdates"], "0")

    def test_empty_timers_and_ports_remove_them(self):
        timers = (
            "<localport>8766</localport><remoteport>8766</remoteport><heartbeatdelay>5000</heartbeatdelay><maxresponsedelay>30000</maxresponsedelay>"
            "<maxackdelay>30000</maxackdelay><maxunackedclients>2</maxunackedclients><maxrejectedleaseupdates>0</maxrejectedleaseupdates>"
        )
        self.write_config(kea=SYNCED.replace("</ha>", timers + "</ha>"))
        params = dict(localport="", remoteport="", heartbeatdelay="", maxresponsedelay="", maxackdelay="", maxunackedclients="", maxrejectedleaseupdates="")
        result = self.run_module(changed=True, **params)
        self.assertEqual(
            result["commands"],
            [
                "update dhcp_ha kea set localport=none, remoteport=none, heartbeatdelay=none, maxresponsedelay=none, maxackdelay=none, "
                "maxunackedclients=none, maxrejectedleaseupdates=none"
            ],
        )
        self.assertEqual(self.stored(), dict(enable="", role="standby", localip="192.168.4.2", remoteip="192.168.4.1", remotename="fw1"))
        self.run_module(**params)

    def test_empty_localname_removes_it(self):
        self.write_config(kea=SYNCED.replace("<enable>", "<localname></localname><enable>"))
        self.run_module(changed=True, localname="")
        self.assertNotIn("localname", self.stored())
        self.run_module(localname="")

    @parameterized.expand([("localip",), ("remotename",), ("remoteip",)])
    def test_empty_peer_setting_removes_it(self, field):
        self.write_config(kea=SYNCED.replace("<enable></enable><role>standby</role>", ""))
        result = self.run_module(changed=True, **{field: ""})
        self.assertEqual(result["commands"], ["update dhcp_ha kea set {0}=none".format(field)])
        self.assertNotIn(field, self.stored())
        self.run_module(**{field: ""})

    def test_disable_and_remove_peer_settings(self):
        self.write_config(kea=SYNCED.replace("</ha>", "<heartbeatdelay>5000</heartbeatdelay></ha>"))
        self.run_module(changed=True, enable=False, localip="", remotename="", remoteip="")
        self.assertEqual(self.stored(), dict(heartbeatdelay="5000"))

    def test_inet6(self):
        result = self.run_module(changed=True, ipprotocol="inet6", **PRIMARY)
        self.assertEqual(result["commands"][0].split(" set ")[0], "update dhcp_ha kea6")
        self.assertEqual(self.stored("kea6"), STORED_PRIMARY)
        self.assertIsNone(self.stored("kea"))
        self.assertIn('services_dhcpd_configure("inet6");', self.phpshell.call_args[0][0])

    def test_check_mode(self):
        self.run_module(changed=True, _ansible_check_mode=True, **PRIMARY)
        self.assertIsNone(self.stored())
        self.assertFalse(os.path.exists(self.backup_file))
        self.phpshell.assert_not_called()

    def test_untouched_configuration(self):
        self.run_module()
        self.run_module(ipprotocol="inet6")
        self.write_config(kea=SYNCED)
        self.run_module(enable=True, role="standby")
        self.assertFalse(os.path.exists(self.backup_file))
        self.phpshell.assert_not_called()

    @parameterized.expand(
        [
            ("localname must be hostname-like", dict(localname="fw 1")),
            ("remotename must be hostname-like", dict(remotename="-fw2")),
            ("localip must be a valid", dict(localip="192.168.4.300")),
            ("remoteip must be a valid", dict(remoteip="fw2")),
            ("localport must be an integer between 1 and 65535", dict(localport=0)),
            ("remoteport must be an integer between 1 and 65535", dict(remoteport=65536)),
            ("localport must be an integer between 1 and 65535", dict(localport="http")),
            ("heartbeatdelay must be an integer, 0 or more", dict(heartbeatdelay=-1)),
            ("maxackdelay must be an integer, 0 or more", dict(maxackdelay="1.5")),
            ("maxrejectedleaseupdates must be an integer, 0 or more", dict(maxrejectedleaseupdates=True)),
            ("remotename is required", dict(enable=True, localip="192.168.4.1", remoteip="192.168.4.2")),
            ("localip is required", dict(enable=True, remotename="fw2", remoteip="192.168.4.2")),
            ("remoteip is required", dict(enable=True, localip="192.168.4.1", remotename="fw2", remoteip="")),
            ("scert is required with tls", dict(tls=True)),
            ("certificate 'Missing' not found", dict(tls=True, scert="Missing")),
            ("certificate 'No key' has no private key", dict(tls=True, scert="No key")),
            ("mutualtls requires tls", dict(mutualtls=True, ccert="DHCP HA client")),
            ("ccert is required with mutualtls", dict(tls=True, scert="DHCP HA", mutualtls=True)),
        ]
    )
    def test_invalid_option(self, msg, params):
        with set_module_args(params):
            self.assertIn(msg, self.failed()["msg"])
        self.assertFalse(os.path.exists(self.backup_file))
