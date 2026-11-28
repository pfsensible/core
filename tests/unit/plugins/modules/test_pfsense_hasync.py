# Copyright: (c) 2026, Romain Tiennot
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import os
import xml.etree.ElementTree as ET

from parameterized import parameterized

from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args
from ansible_collections.pfsensible.core.plugins.modules import pfsense_hasync
from .pfsense_module import TestPFSenseModule


INTERFACES = (
    "<interfaces>"
    "<wan><enable></enable><if>vmx0</if><descr>WAN</descr></wan>"
    "<lan><enable></enable><if>vmx1</if><descr>LAN</descr></lan>"
    "<opt1><enable></enable><if>vmx2</if><descr>SYNC</descr></opt1>"
    "<opt2><if>vmx3</if><descr>SPARE</descr></opt2>"
    "</interfaces>"
)
USERS = (
    "<user><name>admin</name><uid>0</uid><bcrypt-hash>$2y$10$fakehashfakehashfakehash</bcrypt-hash></user>"
    "<user><name>hasync</name><uid>2000</uid><priv>system-xmlrpc-ha-sync</priv><bcrypt-hash>$2y$10$fakehashfakehashfakehash</bcrypt-hash></user>"
)

OLD_PASSWORD = "Fake-old-sync-password"
NEW_PASSWORD = "Fake-new-sync-password"
REDACTED = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"

SYNC_ALL = dict(
    synchronizeusers=True,
    synchronizeauthservers=True,
    synchronizecerts=True,
    synchronizerules=True,
    synchronizeschedules=True,
    synchronizealiases=True,
    synchronizenat=True,
    synchronizeipsec=True,
    synchronizeopenvpn=True,
    synchronizedhcpd=True,
    synchronizedhcrelay=True,
    synchronizekea6=True,
    synchronizedhcrelay6=True,
    synchronizewol=True,
    synchronizestaticroutes=True,
    synchronizevirtualip=True,
    synchronizetrafficshaper=True,
    synchronizetrafficshaperlimiter=True,
    synchronizednsforwarder=True,
    synchronizecaptiveportal=True,
)
PRIMARY = dict(pfsyncenabled=True, pfsyncinterface="SYNC", pfsyncpeerip="192.0.2.2", synchronizetoip="192.0.2.2", username="hasync", adminsync=True)

# What the page stores on a primary, and on a secondary
STORED_PRIMARY = (
    "<hasync><pfsyncenabled>on</pfsyncenabled><pfsyncinterface>opt1</pfsyncinterface><pfhostid></pfhostid><pfsyncpeerip>192.0.2.2</pfsyncpeerip>"
    "<synchronizetoip>192.0.2.2</synchronizetoip><username>hasync</username><password>{0}</password>"
    "<synchronizeusers>on</synchronizeusers><synchronizerules>on</synchronizerules><synchronizenat>on</synchronizenat></hasync>".format(OLD_PASSWORD)
)
STORED_SECONDARY = (
    "<hasync><adminsync>on</adminsync><pfsyncenabled>on</pfsyncenabled><pfhostid></pfhostid><pfsyncpeerip>192.0.2.1</pfsyncpeerip>"
    "<pfsyncinterface>opt1</pfsyncinterface><synchronizetoip></synchronizetoip><username></username><password></password></hasync>"
)


class TestPFSenseHASyncModule(TestPFSenseModule):
    module = pfsense_hasync

    def setUp(self):
        super(TestPFSenseHASyncModule, self).setUp()
        self.write_config()

    def write_config(self, hasync=""):
        with open(self.tmp_file, "w") as config:
            config.write("<pfsense><version>24.0</version><system>{0}</system>{1}{2}</pfsense>".format(USERS, INTERFACES, hasync))

    def run_module(self, changed=False, **params):
        with set_module_args(params):
            result = self.changed(changed)
        for password in (OLD_PASSWORD, NEW_PASSWORD):
            self.assertNotIn(password, repr(result))
        return result

    def stored(self):
        hasync = ET.parse(self.tmp_file).find("hasync")
        return None if hasync is None else {child.tag: child.text or "" for child in hasync}

    def applied(self):
        """the PHP the module ran, empty if none"""
        return self.phpshell.call_args[0][0] if self.phpshell.called else ""

    def test_primary_and_repeat(self):
        params = dict(PRIMARY, password=OLD_PASSWORD, **SYNC_ALL)
        result = self.run_module(changed=True, **params)
        self.assertEqual(
            self.stored(),
            dict(
                pfsyncenabled="on",
                pfsyncinterface="opt1",
                pfsyncpeerip="192.0.2.2",
                synchronizetoip="192.0.2.2",
                username="hasync",
                password=OLD_PASSWORD,
                adminsync="on",
                **dict((field, "on") for field in SYNC_ALL),
            ),
        )
        self.assertEqual(
            result["commands"],
            [
                "update hasync hasync set pfsyncenabled=True, pfsyncinterface='SYNC', pfsyncpeerip='192.0.2.2', synchronizetoip='192.0.2.2', "
                "username='hasync', password='{0}', adminsync=True, ".format(REDACTED)
                + ", ".join("{0}=True".format(field) for field in SYNC_ALL)
            ],
        )
        self.assertIn("interfaces_sync_setup();", self.applied())
        self.assertNotIn("filter_configure();", self.applied())
        self.phpshell.reset_mock()
        self.run_module(**params)
        self.assertFalse(self.phpshell.called)

    def test_secondary_and_repeat(self):
        params = dict(pfsyncenabled=True, pfsyncinterface="opt1", pfsyncpeerip="192.0.2.1", pfhostid="", synchronizetoip="", username="", password="")
        result = self.run_module(changed=True, **params)
        self.assertEqual(
            self.stored(), dict(pfsyncenabled="on", pfsyncinterface="opt1", pfsyncpeerip="192.0.2.1", pfhostid="", synchronizetoip="", username="", password="")
        )
        self.assertEqual(
            result["commands"],
            [
                "update hasync hasync set pfsyncenabled=True, pfsyncinterface='SYNC', pfhostid='', pfsyncpeerip='192.0.2.1', "
                "synchronizetoip='', username='', password=''"
            ],
        )
        self.assertEqual(self.applied(), pfsense_hasync.PFSYNC_PHP_COMMAND)
        self.run_module(**params)

    def test_what_the_page_stores_gives_no_change(self):
        self.write_config(STORED_SECONDARY)
        self.run_module(
            pfsyncenabled=True, pfsyncinterface="SYNC", pfsyncpeerip="192.0.2.1", pfhostid="", synchronizetoip="", username="", password="", adminsync=True
        )
        self.write_config(STORED_PRIMARY)
        self.run_module(
            password=OLD_PASSWORD,
            password_after_sync=True,
            synchronizeusers=True,
            synchronizerules=True,
            synchronizenat=True,
            synchronizeipsec=False,
            adminsync=False,
            **dict((field, value) for field, value in PRIMARY.items() if field != "adminsync"),
        )
        self.assertFalse(os.path.exists(self.backup_file))
        self.phpshell.assert_not_called()

    def test_untouched_configuration(self):
        self.run_module()
        self.run_module(password_after_sync=True)
        self.assertIsNone(self.stored())
        self.assertFalse(os.path.exists(self.backup_file))

    def test_check_mode(self):
        result = self.run_module(changed=True, _ansible_check_mode=True, _ansible_diff=True, password=OLD_PASSWORD, **PRIMARY)
        self.assertEqual(result["diff"]["after"]["password"], REDACTED)
        self.assertIsNone(self.stored())
        self.assertFalse(os.path.exists(self.backup_file))
        self.phpshell.assert_not_called()

    def test_unticked_box_is_removed(self):
        self.write_config(STORED_PRIMARY)
        result = self.run_module(changed=True, synchronizenat=False, synchronizeipsec=False)
        self.assertEqual(result["commands"], ["update hasync hasync set synchronizenat=False"])
        stored = self.stored()
        self.assertNotIn("synchronizenat", stored)
        self.assertNotIn("synchronizeipsec", stored)
        self.assertEqual(stored["synchronizerules"], "on")
        self.assertEqual(stored["password"], OLD_PASSWORD)
        self.phpshell.assert_not_called()
        self.run_module(synchronizenat=False)

    def test_configuration_sync_settings_need_no_apply(self):
        self.write_config(STORED_PRIMARY)
        result = self.run_module(changed=True, synchronizetoip="2001:db8::2", username="admin", adminsync=True, synchronizealiases=True)
        self.assertEqual(
            result["commands"], ["update hasync hasync set synchronizetoip='2001:db8::2', username='admin', adminsync=True, synchronizealiases=True"]
        )
        self.assertEqual(self.stored()["synchronizetoip"], "2001:db8::2")
        self.phpshell.assert_not_called()

    @parameterized.expand(
        [
            (dict(pfsyncenabled=False), "pfsyncenabled=False"),
            (dict(pfsyncinterface="lo0"), "pfsyncinterface='lo0'"),
            (dict(pfsyncinterface="LAN"), "pfsyncinterface='LAN'"),
            (dict(pfsyncpeerip=""), "pfsyncpeerip=''"),
            (dict(pfsyncpeerip="192.0.2.3"), "pfsyncpeerip='192.0.2.3'"),
        ]
    )
    def test_pfsync_change_reconfigures_pfsync(self, params, command):
        self.write_config(STORED_PRIMARY)
        result = self.run_module(changed=True, **params)
        self.assertEqual(result["commands"], ["update hasync hasync set " + command])
        self.assertEqual(self.applied(), pfsense_hasync.PFSYNC_PHP_COMMAND)

    def test_interface_by_internal_name_or_description(self):
        self.write_config(STORED_PRIMARY)
        self.run_module(pfsyncinterface="opt1")
        self.run_module(pfsyncinterface="sync")
        self.run_module(changed=True, pfsyncinterface="lan")
        self.assertEqual(self.stored()["pfsyncinterface"], "lan")

    def test_host_id(self):
        self.write_config(STORED_PRIMARY)
        result = self.run_module(changed=True, pfhostid="FF01")
        self.assertEqual(result["commands"], ["update hasync hasync set pfhostid='ff01'"])
        self.assertEqual(self.stored()["pfhostid"], "ff01")
        self.assertEqual(self.applied(), pfsense_hasync.FILTER_PHP_COMMAND)
        self.phpshell.reset_mock()
        self.run_module(pfhostid="ff01")
        self.run_module(pfhostid="FF01")
        self.run_module(changed=True, pfhostid="")
        self.assertEqual(self.stored()["pfhostid"], "")
        self.assertEqual(self.applied(), pfsense_hasync.FILTER_PHP_COMMAND)

    def test_empty_fields_are_stored_without_apply(self):
        result = self.run_module(changed=True, pfhostid="", pfsyncpeerip="", pfsyncenabled=False)
        self.assertEqual(result["commands"], ["update hasync hasync set pfhostid='', pfsyncpeerip=''"])
        self.assertEqual(self.stored(), dict(pfhostid="", pfsyncpeerip=""))
        self.phpshell.assert_not_called()

    def test_both_applies(self):
        self.write_config(STORED_PRIMARY)
        self.run_module(changed=True, pfhostid="1", pfsyncpeerip="")
        self.assertEqual(self.applied(), pfsense_hasync.PFSYNC_PHP_COMMAND + pfsense_hasync.FILTER_PHP_COMMAND)

    def test_password_change(self):
        self.write_config(STORED_PRIMARY)
        result = self.run_module(changed=True, password=NEW_PASSWORD, _ansible_diff=True)
        self.assertEqual(result["commands"], ["update hasync hasync set password='{0}'".format(REDACTED)])
        self.assertEqual(result["diff"]["before"]["password"], "(previous value)")
        self.assertEqual(result["diff"]["after"]["password"], REDACTED)
        self.assertEqual(self.stored()["password"], NEW_PASSWORD)
        self.phpshell.assert_not_called()

        # Kept when omitted, and hidden from the diff of another change
        result = self.run_module(changed=True, username="admin", _ansible_diff=True)
        self.assertEqual(result["diff"]["before"]["password"], REDACTED)
        self.assertEqual(result["diff"]["after"]["password"], REDACTED)
        self.assertEqual(self.stored()["password"], NEW_PASSWORD)

        result = self.run_module(changed=True, password="")
        self.assertEqual(result["commands"], ["update hasync hasync set password=''"])
        self.assertEqual(self.stored()["password"], "")

    def test_password_cancels_a_pending_switch(self):
        pending = STORED_PRIMARY.replace("</hasync>", "<new_password>{0}</new_password></hasync>".format(NEW_PASSWORD))
        self.write_config(pending)
        result = self.run_module(changed=True, password=OLD_PASSWORD, _ansible_diff=True)
        self.assertEqual(result["commands"], ["update hasync hasync set new_password=none"])
        self.assertEqual(result["diff"]["before"]["new_password"], REDACTED)
        self.assertNotIn("new_password", self.stored())
        self.assertEqual(self.stored()["password"], OLD_PASSWORD)

        self.write_config(pending)
        result = self.run_module(changed=True, password="Fake-third-password")
        self.assertEqual(result["commands"], ["update hasync hasync set password='{0}', new_password=none".format(REDACTED)])
        self.assertNotIn("new_password", self.stored())

        # Left alone when the task does not give the password
        self.write_config(pending)
        self.run_module(changed=True, synchronizeipsec=True)
        self.assertEqual(self.stored()["new_password"], NEW_PASSWORD)

    def test_password_after_sync(self):
        self.write_config(STORED_PRIMARY)
        result = self.run_module(changed=True, password=NEW_PASSWORD, password_after_sync=True, _ansible_diff=True)
        self.assertEqual(result["commands"], ["update hasync hasync set new_password='{0}'".format(REDACTED)])
        self.assertEqual(result["diff"]["before"]["password"], REDACTED)
        self.assertEqual(result["diff"]["after"]["password"], REDACTED)
        self.assertEqual(result["diff"]["after"]["new_password"], REDACTED)
        self.assertEqual(self.stored()["password"], OLD_PASSWORD)
        self.assertEqual(self.stored()["new_password"], NEW_PASSWORD)
        self.phpshell.assert_not_called()

        # Waiting for the sync
        self.run_module(password=NEW_PASSWORD, password_after_sync=True)

        # Another password replaces the pending one
        self.run_module(changed=True, password="Fake-third-password", password_after_sync=True)
        self.assertEqual(self.stored()["password"], OLD_PASSWORD)
        self.assertEqual(self.stored()["new_password"], "Fake-third-password")

        # What rc.filter_synchronize leaves after a successful sync
        self.write_config(STORED_PRIMARY.replace(OLD_PASSWORD, NEW_PASSWORD))
        self.run_module(password=NEW_PASSWORD, password_after_sync=True)

        # Back to the current password: the pending switch is cancelled
        self.write_config(STORED_PRIMARY.replace("</hasync>", "<new_password>{0}</new_password></hasync>".format(NEW_PASSWORD)))
        self.run_module(changed=True, password=OLD_PASSWORD, password_after_sync=True)
        self.assertNotIn("new_password", self.stored())

    @parameterized.expand(
        [
            ("no stored password", STORED_SECONDARY, dict()),
            ("another user", STORED_PRIMARY, dict(username="admin")),
            ("empty password", STORED_PRIMARY, dict(password="")),
        ]
    )
    def test_password_after_sync_stores_at_once(self, dummy, hasync, params):
        self.write_config(hasync)
        password = params.pop("password", NEW_PASSWORD)
        self.run_module(changed=True, password=password, password_after_sync=True, **params)
        self.assertEqual(self.stored()["password"], password)
        self.assertNotIn("new_password", self.stored())

    def test_password_after_sync_for_admin(self):
        self.write_config(
            STORED_PRIMARY.replace("hasync</username>", "admin</username>").replace("<synchronizeusers>", "<adminsync>on</adminsync><synchronizeusers>")
        )
        self.run_module(changed=True, password=NEW_PASSWORD, password_after_sync=True)
        self.assertEqual(self.stored()["new_password"], NEW_PASSWORD)

        # An empty username is admin
        self.write_config(STORED_PRIMARY.replace("hasync</username>", "</username>"))
        self.run_module(changed=True, password=NEW_PASSWORD, password_after_sync=True, adminsync=True)
        self.assertEqual(self.stored()["new_password"], NEW_PASSWORD)

    @parameterized.expand(
        [
            ("password_after_sync requires synchronizetoip", STORED_PRIMARY, dict(synchronizetoip="")),
            ("password_after_sync requires synchronizeusers", STORED_PRIMARY, dict(synchronizeusers=False)),
            ("password_after_sync requires synchronizeusers", STORED_PRIMARY.replace("<synchronizeusers>on</synchronizeusers>", ""), dict()),
            ("user 'missing' not found", STORED_PRIMARY.replace("hasync</username>", "missing</username>"), dict()),
            (
                "password_after_sync requires adminsync, to copy the new password of 'admin'",
                STORED_PRIMARY.replace("hasync</username>", "admin</username>"),
                dict(),
            ),
            ("password_after_sync requires adminsync", STORED_PRIMARY.replace("hasync</username>", "</username>"), dict(adminsync=False)),
        ]
    )
    def test_password_after_sync_requirements(self, msg, hasync, params):
        self.write_config(hasync)
        with set_module_args(dict(params, password=NEW_PASSWORD, password_after_sync=True)):
            result = self.failed()
        self.assertIn(msg, result["msg"])
        self.assertNotIn(NEW_PASSWORD, repr(result))
        self.assertFalse(os.path.exists(self.backup_file))

    def test_other_fields_are_kept(self):
        self.write_config(STORED_PRIMARY.replace("</hasync>", "<futurefield>kept</futurefield></hasync>"))
        self.run_module(changed=True, synchronizeusers=False)
        self.assertEqual(self.stored()["futurefield"], "kept")

    @parameterized.expand(
        [
            ("pfhostid must be a non-zero hexadecimal string", dict(pfhostid="0")),
            ("pfhostid must be a non-zero hexadecimal string", dict(pfhostid="00000000")),
            ("pfhostid must be a non-zero hexadecimal string", dict(pfhostid="123456789")),
            ("pfhostid must be a non-zero hexadecimal string", dict(pfhostid="fw1")),
            ("pfhostid must be a non-zero hexadecimal string", dict(pfhostid=" 1")),
            ("pfsyncpeerip must be an IPv4 address", dict(pfsyncpeerip="2001:db8::2")),
            ("pfsyncpeerip must be an IPv4 address", dict(pfsyncpeerip="fw2")),
            ("synchronizetoip must be a valid IPv4 or IPv6 address", dict(synchronizetoip="fw2")),
            ("synchronizetoip must be a valid IPv4 or IPv6 address", dict(synchronizetoip="192.0.2.0/24")),
            ("pfsyncinterface: 'SPARE' is not an enabled interface", dict(pfsyncinterface="SPARE")),
            ("pfsyncinterface: 'opt2' is not an enabled interface", dict(pfsyncinterface="opt2")),
            ("pfsyncinterface: 'missing' is not an enabled interface", dict(pfsyncinterface="missing")),
            ("pfsyncinterface: '' is not an enabled interface", dict(pfsyncinterface="")),
        ]
    )
    def test_invalid_option(self, msg, params):
        with set_module_args(params):
            self.assertIn(msg, self.failed()["msg"])
        self.assertFalse(os.path.exists(self.backup_file))
