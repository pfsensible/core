# Copyright: (c) 2026, Romain Tiennot
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import json
import os

from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args
from ansible_collections.pfsensible.core.plugins.modules import pfsense_config_info

from .pfsense_module import TestPFSenseModule

REDACTED = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"

# Every secret below is made up for these tests, and each one is unique so that the tests can look for it in the output
CONFIG = """<pfsense>
  <version>24.0</version>
  <dhcpbackend>kea</dhcpbackend>
  <system>
    <hostname>fw</hostname>
    <user>
      <name>admin</name><scope>system</scope><uid>0</uid><bcrypt-hash>fake-bcrypt-hash-1</bcrypt-hash><priv>user-shell-access</priv>
      <authorizedkeys>c3NoLWVkMjU1MTkgQUFBQSB0ZXN0</authorizedkeys><ipsecpsk></ipsecpsk>
    </user>
    <user><name>alice</name><scope>user</scope><uid>2000</uid><sha512-hash>fake-sha512-hash-2</sha512-hash><priv>page-all</priv><priv>user-ssh</priv></user>
    <authserver><name>LDAP</name><ldap_bindpw>fake-bind-password-3</ldap_bindpw><ldap_caref>5f00</ldap_caref></authserver>
  </system>
  <hasync>
    <pfsyncenabled>on</pfsyncenabled>
    <pfsyncpeerip>192.0.2.2</pfsyncpeerip>
    <synchronizetoip>192.0.2.2</synchronizetoip>
    <username>admin</username>
    <password>fake-sync-password-4</password>
    <synchronizeusers>on</synchronizeusers>
  </hasync>
  <syslog><nologdefaultpass></nologdefaultpass><nologdefaultblock>  </nologdefaultblock><reverse>\n\t\tyes\n\t</reverse><sourceip> lan </sourceip></syslog>
  <filter>
    <rule><type>pass</type><interface>lan</interface><gateway>WAN_GW</gateway><descr>to the internet</descr></rule>
    <rule><type>block</type><interface>wan</interface><sched>night</sched></rule>
  </filter>
  <schedules></schedules>
  <shaper><queue></queue></shaper>
  <dnshaper><queue>
  </queue><queue></queue></dnshaper>
  <nat><outbound><mode>automatic</mode></outbound><dup>one</dup><dup>two</dup></nat>
  <unbound><enable></enable><acls><aclname>lan</aclname><aclaction>allow</aclaction></acls></unbound>
  <ipsec>
    <phase1><ikeid>1</ikeid><descr>tunnel</descr><pre-shared-key>fake-psk-5</pre-shared-key><mobile></mobile></phase1>
    <client><enable></enable><user_source>Local Database</user_source></client>
    <logging><ike>1</ike><tls>2</tls></logging>
  </ipsec>
  <openvpn>
    <openvpn-server><vpnid>1</vpnid><tls>fake-tls-key-6</tls><shared_key></shared_key><custom_options>verb 3</custom_options></openvpn-server>
    <openvpn-client><vpnid>2</vpnid><tls>fake-tls-key-14</tls></openvpn-client>
  </openvpn>
  <sshdata><sshkeyfile><filename>ssh_host_ed25519_key</filename><xmldata>ZmFrZSBob3N0IGtleSAxNQ==</xmldata></sshkeyfile></sshdata>
  <dhcpd>
    <lan><enable></enable><staticmap><mac>00:00:5e:00:53:01</mac><ipaddr>192.0.2.10</ipaddr></staticmap></lan>
    <dhcpddata><xmldatafile><path>/var/lib/kea</path><data>ZmFrZSBsZWFzZXMgMTY=</data></xmldatafile></dhcpddata>
  </dhcpd>
  <cert><refid>5f01</refid><descr>webgui</descr><crt>LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t</crt><prv>fake-private-key-7</prv></cert>
  <installedpackages>
    <freeradius><config>
      <varusersusername>bob</varusersusername><varuserspassword>fake-radius-password-8</varuserspassword>
      <varusersmotpinitsecret>fake-motp-secret-9</varusersmotpinitsecret><varusersmotppin>fake-pin-10</varusersmotppin>
    </config></freeradius>
    <freeradiusclients><config><varclientip>127.0.0.1</varclientip><varclientsharedsecret>fake-nas-secret-11</varclientsharedsecret></config></freeradiusclients>
    <frrglobalraw><config>
      <frr>ZmFrZSBmcnIgcmF3IGNvbmZpZyAxMg==</frr><zebra></zebra><frrrunning>ZmFrZSBmcnIgcnVubmluZyAxNw==</frrrunning>
    </config></frrglobalraw>
    <frr><config><enable>on</enable><password>fake-vty-password-13</password><routerid>192.0.2.1</routerid></config></frr>
    <frrbgpneighbors><config><peer>192.0.2.9</peer><sendcommunity>all</sendcommunity></config></frrbgpneighbors>
  </installedpackages>
  <dup>one</dup><dup>two</dup>
  <revision><time>1764424300</time><description>pfsense_rewrite_config</description><username>admin@192.0.2.10 (Local Database)</username></revision>
</pfsense>"""

SECRETS = ["fake-bcrypt-hash-1", "fake-sha512-hash-2", "fake-bind-password-3", "fake-sync-password-4", "fake-psk-5", "fake-tls-key-6"]
SECRETS += ["fake-private-key-7", "fake-radius-password-8", "fake-motp-secret-9", "fake-pin-10", "fake-nas-secret-11"]
SECRETS += ["ZmFrZSBmcnIgcmF3IGNvbmZpZyAxMg==", "fake-vty-password-13", "fake-tls-key-14", "ZmFrZSBob3N0IGtleSAxNQ==", "ZmFrZSBsZWFzZXMgMTY="]
SECRETS += ["ZmFrZSBmcnIgcnVubmluZyAxNw=="]

# Config History as the PHP command returns it: in the order of the cache file, which is not always the order of time
OLDEST = dict(time=1764420000, description="admin@192.0.2.10 (Local Database): Firewall: Aliases - saved", version="24.0", filesize=40987)
MERGE = dict(time=1764423958, description="Merged in config (aliases, filter, nat sections) from XMLRPC client.", version="24.0", filesize=41105)
NEWEST = dict(time=1764424212, description="admin@192.0.2.10 (Local Database): Firewall: Rules - saved", version="24.0", filesize=41230)


class TestPFSenseConfigInfoModule(TestPFSenseModule):
    module = pfsense_config_info

    def setUp(self):
        super(TestPFSenseConfigInfoModule, self).setUp()
        with open(self.tmp_file, "w") as config_file:
            config_file.write(CONFIG)

    def run_module(self, paths, **params):
        params["paths"] = paths
        with set_module_args(params):
            return self.changed(False)

    def get(self, paths, **params):
        return self.run_module(paths, **params)["config"]

    def test_returns_values_as_config_get_path_does(self):
        values = {
            "dhcpbackend": "kea",
            "system/hostname": "fw",
            "hasync/pfsyncpeerip": "192.0.2.2",
            # An empty element is an empty string, spaces included. Tabs and line breaks around a value are dropped, not spaces
            "syslog/nologdefaultblock": "",
            "syslog/reverse": "yes",
            "syslog/sourceip": " lan ",
            "schedules": "",
            "unbound/enable": "",
            # Missing paths
            "captiveportal": None,
            "system/domain": None,
            "system/hostname/fw": None,
            # An element with children is a dict, and a list element is a list even with a single entry
            "nat/outbound": {"mode": "automatic"},
            "unbound/acls": [{"aclname": "lan", "aclaction": "allow"}],
            "system/user/1/priv": ["page-all", "user-ssh"],
            "system/user/0/priv": ["user-shell-access"],
            "system/user/1/name": "alice",
            "filter/rule/1/sched": "night",
            "filter/rule/0/sched": None,
            "ipsec/phase1/0/mobile": "",
            "ipsec/client/enable": "",
            # Entries of a list are given by their position only
            "system/user/2": None,
            "system/user/admin": None,
            "system/user/00": None,
            "system/user/-1": None,
            "hasync/0": None,
            # pfSense drops the empty entries of a list
            "shaper/queue": [],
            "dnshaper": {"queue": []},
            # A repeated element that is not a list in pfSense (which refuses such a configuration)
            "dup": ["one", "two"],
            "nat": {"outbound": {"mode": "automatic"}, "dup": ["one", "two"]},
            # Names are not XPath expressions
            "system/*": None,
            "system/.": None,
            "system/..": None,
            "system/user[1]": None,
        }
        self.assertEqual(self.get(list(values)), values)

    def test_hides_the_secrets(self):
        paths = ["system", "hasync", "ipsec/phase1", "ipsec/logging", "openvpn", "cert", "installedpackages", "sshdata", "dhcpd"]
        paths += ["hasync/password", "cert/0/prv", "openvpn/openvpn-client/0/tls", "openvpn/openvpn-server"]
        config = self.get(paths)
        self.assertEqual(
            config["system"]["user"][0],
            dict(
                name="admin",
                scope="system",
                uid="0",
                priv=["user-shell-access"],
                authorizedkeys="c3NoLWVkMjU1MTkgQUFBQSB0ZXN0",
                ipsecpsk="",
                **{"bcrypt-hash": REDACTED},
            ),
        )
        self.assertEqual(config["system"]["user"][1]["sha512-hash"], REDACTED)
        self.assertEqual(config["system"]["authserver"], [dict(name="LDAP", ldap_bindpw=REDACTED, ldap_caref="5f00")])
        self.assertEqual(config["hasync"]["password"], REDACTED)
        self.assertEqual(config["hasync"]["username"], "admin")
        self.assertEqual(config["hasync/password"], REDACTED)
        self.assertEqual(config["ipsec/phase1"], [{"ikeid": "1", "descr": "tunnel", "pre-shared-key": REDACTED, "mobile": ""}])
        # The OpenVPN key is hidden, not the IPsec log level of the same name, and the path to it does not matter
        openvpn_server = [dict(vpnid="1", tls=REDACTED, shared_key="", custom_options="verb 3")]
        self.assertEqual(config["openvpn"], {"openvpn-server": openvpn_server, "openvpn-client": [dict(vpnid="2", tls=REDACTED)]})
        self.assertEqual(config["openvpn/openvpn-server"], openvpn_server)
        self.assertEqual(config["openvpn/openvpn-client/0/tls"], REDACTED)
        self.assertEqual(config["ipsec/logging"], dict(ike="1", tls="2"))
        # The files that pfSense keeps in its configuration
        self.assertEqual(config["sshdata"], dict(sshkeyfile=[dict(filename="ssh_host_ed25519_key", xmldata=REDACTED)]))
        self.assertEqual(
            config["dhcpd"],
            dict(
                lan=dict(enable="", staticmap=[dict(mac="00:00:5e:00:53:01", ipaddr="192.0.2.10")]),
                dhcpddata=dict(xmldatafile=[dict(path="/var/lib/kea", data=REDACTED)]),
            ),
        )
        self.assertEqual(config["cert"], [dict(refid="5f01", descr="webgui", crt="LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t", prv=REDACTED)])
        self.assertEqual(config["cert/0/prv"], REDACTED)
        packages = config["installedpackages"]
        self.assertEqual(
            packages["freeradius"]["config"],
            [dict(varusersusername="bob", varuserspassword=REDACTED, varusersmotpinitsecret=REDACTED, varusersmotppin=REDACTED)],
        )
        self.assertEqual(packages["freeradiusclients"]["config"], [dict(varclientip="127.0.0.1", varclientsharedsecret=REDACTED)])
        # The raw FRR configurations hold its passwords: they are hidden, and an empty one stays empty
        self.assertEqual(packages["frrglobalraw"]["config"], [dict(frr=REDACTED, zebra="", frrrunning=REDACTED)])
        # A known secret name on an element with children is a section, not a secret
        self.assertEqual(packages["frr"]["config"], [dict(enable="on", password=REDACTED, routerid="192.0.2.1")])
        # A name that only looks like a secret is hidden too
        self.assertEqual(packages["frrbgpneighbors"]["config"], [dict(peer="192.0.2.9", sendcommunity=REDACTED)])
        output = json.dumps(config)
        for secret in SECRETS:
            self.assertNotIn(secret, output)

    def test_hides_the_secrets_whatever_the_case(self):
        # pfSense's XML parser reads element names in lowercase, so these are the same fields as their lowercase names
        acme = "<acme><config><Password>fake-acme-password-18</Password><DNS_Token>fake-acme-token-19</DNS_Token><Mode>dns</Mode></config></acme>"
        config = CONFIG.replace("<frr><config>", acme + "<frr><config>")
        config = config.replace("<vpnid>2</vpnid><tls>fake-tls-key-14</tls>", "<vpnid>2</vpnid><TLS>fake-tls-key-14</TLS>")
        config = config.replace("<dhcpddata>", "<leases><XmlDataFile><Data>ZmFrZSBsZWFzZXMgMjA=</Data></XmlDataFile></leases><dhcpddata>")
        with open(self.tmp_file, "w") as config_file:
            config_file.write(config)
        paths = ["installedpackages/acme/config", "openvpn/openvpn-client", "dhcpd/leases"]
        result = self.get(paths)
        self.assertEqual(result["installedpackages/acme/config"], [dict(Password=REDACTED, DNS_Token=REDACTED, Mode="dns")])
        self.assertEqual(result["openvpn/openvpn-client"], [dict(vpnid="2", TLS=REDACTED)])
        self.assertEqual(result["dhcpd/leases"], dict(XmlDataFile=dict(Data=REDACTED)))
        for secret in ("fake-acme-password-18", "fake-acme-token-19", "fake-tls-key-14", "ZmFrZSBsZWFzZXMgMjA="):
            self.assertNotIn(secret, json.dumps(result))
        # reveal is read in lowercase too
        path = "installedpackages/frrbgpneighbors/config/0/sendcommunity"
        self.assertEqual(self.get([path], reveal=["SendCommunity"]), {path: "all"})
        with set_module_args(dict(paths=paths, reveal=["PRV"])):
            self.assertEqual(self.failed()["msg"], "pfsense_config_info never returns the secret fields prv")

    def test_reveals_the_fields_whose_name_only_looks_secret(self):
        paths = ["installedpackages/frrbgpneighbors/config/0/sendcommunity", "filter/rule/0/type", "hasync/password"]
        self.assertEqual(self.get(paths), dict(zip(paths, [REDACTED, "pass", REDACTED])))
        self.assertEqual(self.get(paths, reveal=["sendcommunity", "nologdefaultpass"]), dict(zip(paths, ["all", "pass", REDACTED])))

    def test_refuses_to_reveal_a_secret_field(self):
        with set_module_args(dict(paths=["hasync"], reveal=["sendcommunity", "prv", "tls", "password"])):
            result = self.failed()
        self.assertEqual(result["msg"], "pfsense_config_info never returns the secret fields password, prv, tls")
        self.assertNotIn("config", result)

    def test_refuses_invalid_paths(self):
        for path in ("", "/hasync", "hasync/", "system//user"):
            with self.subTest(path=path), set_module_args(dict(paths=["dhcpbackend", path])):
                self.assertEqual(self.failed()["msg"], "Invalid configuration path: '{0}'".format(path))

    def test_check_mode_returns_the_same_without_writing(self):
        paths = ["hasync", "system/user", "filter/rule", "dnshaper/queue"]
        expected = self.get(paths)
        self.assertEqual(self.get(paths, _ansible_check_mode=True), expected)
        with open(self.tmp_file) as config_file:
            self.assertEqual(config_file.read(), CONFIG)
        self.assertFalse(os.path.exists(self.backup_file))
        self.php.assert_not_called()
        self.phpshell.assert_not_called()

    def test_history_is_not_read_by_default(self):
        self.php.return_value = [NEWEST]
        for params in (dict(), dict(history=False)):
            with self.subTest(params=params):
                result = self.run_module(["dhcpbackend"], **params)
                self.assertEqual(result["config"], dict(dhcpbackend="kea"))
                self.assertNotIn("history", result)
        self.php.assert_not_called()

    def test_history_returns_the_entries_newest_first(self):
        self.php.return_value = [OLDEST, NEWEST, MERGE]
        for check_mode in (False, True):
            with self.subTest(check_mode=check_mode):
                self.php.reset_mock()
                result = self.run_module(["revision"], history=True, _ansible_check_mode=check_mode)
                # The current configuration is not in the history, and its time is a string, as every field
                revision = dict(time="1764424300", description="pfsense_rewrite_config", username="admin@192.0.2.10 (Local Database)")
                self.assertEqual(result["config"], dict(revision=revision))
                self.assertEqual(result["history"], [NEWEST, MERGE, OLDEST])
                for entry in result["history"]:
                    self.assertEqual(sorted(entry), ["description", "filesize", "time", "version"])
                    self.assertIsInstance(entry["time"], int)
                    self.assertIsInstance(entry["description"], str)
                    self.assertIsInstance(entry["version"], str)
                    self.assertIsInstance(entry["filesize"], int)
                # The cache file is read once, without any object, and nothing is written
                self.php.assert_called_once_with(pfsense_config_info.HISTORY_PHP_COMMAND)
                self.assertIn('file_get_contents("/cf/conf/backup/backup.cache")', pfsense_config_info.HISTORY_PHP_COMMAND)
                self.assertIn('["allowed_classes" => false]', pfsense_config_info.HISTORY_PHP_COMMAND)
                self.phpshell.assert_not_called()
                self.assertFalse(os.path.exists(self.backup_file))
                with open(self.tmp_file) as config_file:
                    self.assertEqual(config_file.read(), CONFIG)

    def test_history_without_cache_file(self):
        # The PHP command gives an empty list when the cache file is missing or cannot be read
        self.php.return_value = []
        result = self.run_module(["dhcpbackend"], history=True)
        self.assertEqual(result["history"], [])
        self.assertEqual(result["config"], dict(dhcpbackend="kea"))
