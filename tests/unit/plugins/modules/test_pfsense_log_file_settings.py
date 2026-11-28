# Copyright: (c) 2026, Romain Tiennot
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import os
import xml.etree.ElementTree as ET

from parameterized import parameterized

from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args
from ansible_collections.pfsensible.core.plugins.modules import pfsense_log_file_settings
from .pfsense_module import TestPFSenseModule


# The general logging options, and the settings of another log, which the module leaves alone
GENERAL = "<nentries>50</nentries><reverse></reverse><filter_settings><nentries>100</nentries></filter_settings>"
RESTART = "system_syslogd_start();"


class TestPFSenseLogFileSettingsModule(TestPFSenseModule):
    module = pfsense_log_file_settings

    def setUp(self):
        super(TestPFSenseLogFileSettingsModule, self).setUp()
        self.write_config()

    def write_config(self, settings=""):
        with open(self.tmp_file, "w") as config:
            config.write("<pfsense><version>24.0</version><syslog>{0}{1}</syslog></pfsense>".format(GENERAL, settings))

    def run_module(self, changed=False, **params):
        with set_module_args(params):
            return self.changed(changed)

    def fail_module(self, **params):
        with set_module_args(params):
            return self.failed()["msg"]

    def syslog(self):
        return ET.parse(self.tmp_file).find("syslog")

    def stored(self, tag="ipsec_settings"):
        """the fields of the log's element, in their order, or None without the element"""
        for elt in self.syslog():
            if elt.tag == tag:
                return [(child.tag, child.text) for child in elt]
        return None

    def assert_general_untouched(self):
        syslog = self.syslog()
        self.assertEqual(syslog.findtext("nentries"), "50")
        self.assertIsNotNone(syslog.find("reverse"))
        self.assertEqual(syslog.findtext("filter_settings/nentries"), "100")

    def test_create_and_repeat(self):
        params = dict(name="ipsec", nentries=2000, cronorder="reverse")
        result = self.run_module(changed=True, _ansible_diff=True, **params)
        self.assertEqual(result["commands"], ["create log_file_settings 'ipsec', cronorder='reverse', nentries='2000'"])
        self.assertEqual(self.stored(), [("cronorder", "reverse"), ("nentries", "2000")])
        self.assertEqual(result["diff"], dict(before=dict(), after=dict(cronorder="reverse", nentries="2000")))
        self.assert_general_untouched()
        self.phpshell.assert_not_called()

        os.remove(self.backup_file)
        self.assertEqual(self.run_module(**params)["commands"], [])
        self.assertFalse(os.path.exists(self.backup_file))

    def test_create_every_field(self):
        result = self.run_module(changed=True, name="ipsec", cronorder="forward", nentries=5, logfilesize=100000, rotatecount=0, format="raw")
        self.assertEqual(
            result["commands"],
            ["create log_file_settings 'ipsec', cronorder='forward', nentries='5', logfilesize='100000', rotatecount='0', format='raw'"],
        )
        self.assertEqual(self.stored(), [("cronorder", "forward"), ("nentries", "5"), ("logfilesize", "100000"), ("rotatecount", "0"), ("format", "raw")])
        self.assertIn(RESTART, self.phpshell.call_args[0][0])

    def test_create_empty(self):
        # As the panel saved with every field on the general setting
        result = self.run_module(changed=True, name="ipsec")
        self.assertEqual(result["commands"], ["create log_file_settings 'ipsec'"])
        self.assertEqual(self.stored(), [])
        self.run_module(name="ipsec")

    def test_update_preserves_omitted(self):
        self.write_config("<ipsec_settings><cronorder>reverse</cronorder><nentries>2000</nentries></ipsec_settings>")
        result = self.run_module(changed=True, _ansible_diff=True, name="ipsec", nentries=500)
        self.assertEqual(result["commands"], ["update log_file_settings 'ipsec' set nentries='500'"])
        self.assertEqual(self.stored(), [("cronorder", "reverse"), ("nentries", "500")])
        self.assertEqual(result["diff"], dict(before=dict(cronorder="reverse", nentries="2000"), after=dict(cronorder="reverse", nentries="500")))
        self.assert_general_untouched()
        self.phpshell.assert_not_called()

    def test_update_to_general(self):
        self.write_config("<ipsec_settings><cronorder>reverse</cronorder><nentries>2000</nentries><format>raw</format></ipsec_settings>")
        result = self.run_module(changed=True, name="ipsec", cronorder="general", nentries=-1, format="general", logfilesize=-1)
        self.assertEqual(result["commands"], ["update log_file_settings 'ipsec' set cronorder=none, nentries=none, format=none"])
        # The element stays, empty, as the panel leaves it
        self.assertEqual(self.stored(), [])
        self.phpshell.assert_not_called()
        self.run_module(name="ipsec", cronorder="general", nentries=-1, format="general", logfilesize=-1)

    def test_unchanged(self):
        self.write_config("<ipsec_settings><cronorder>reverse</cronorder><nentries>2000</nentries></ipsec_settings>")
        self.run_module(name="ipsec", cronorder="reverse", nentries=2000, rotatecount=-1)
        self.assertFalse(os.path.exists(self.backup_file))
        self.phpshell.assert_not_called()

    @parameterized.expand(
        [
            ("logfilesize", dict(logfilesize=1000000), "logfilesize='1000000'"),
            ("rotatecount", dict(rotatecount=3), "rotatecount='3'"),
            ("rotatecount_zero", dict(rotatecount=0), "rotatecount='0'"),
            ("general", dict(rotatecount=-1), "rotatecount=none"),
        ]
    )
    def test_rotation_restarts_syslogd(self, dummy, params, command):
        self.write_config("<ipsec_settings><nentries>2000</nentries><rotatecount>7</rotatecount></ipsec_settings>")
        result = self.run_module(changed=True, name="ipsec", **params)
        self.assertEqual(result["commands"], ["update log_file_settings 'ipsec' set " + command])
        self.assertEqual(self.phpshell.call_count, 1)
        self.assertIn(RESTART, self.phpshell.call_args[0][0])

    def test_other_fields_do_not_restart_syslogd(self):
        self.write_config("<ipsec_settings><nentries>2000</nentries><rotatecount>7</rotatecount></ipsec_settings>")
        self.run_module(changed=True, name="ipsec", nentries=500, cronorder="forward", format="formatted", rotatecount=7)
        self.assertEqual(self.stored(), [("nentries", "500"), ("rotatecount", "7"), ("cronorder", "forward"), ("format", "formatted")])
        self.phpshell.assert_not_called()

    def test_remove(self):
        self.write_config("<ipsec_settings><cronorder>reverse</cronorder><nentries>2000</nentries></ipsec_settings>")
        result = self.run_module(changed=True, _ansible_diff=True, name="ipsec", state="absent")
        self.assertEqual(result["commands"], ["delete log_file_settings 'ipsec'"])
        self.assertIsNone(self.stored())
        self.assertEqual(result["diff"], dict(before=dict(cronorder="reverse", nentries="2000"), after=dict()))
        self.assert_general_untouched()
        # The rotation stays the same: syslogd is left alone
        self.phpshell.assert_not_called()

        os.remove(self.backup_file)
        self.run_module(name="ipsec", state="absent")
        self.assertFalse(os.path.exists(self.backup_file))

    def test_remove_rotation_restarts_syslogd(self):
        self.write_config("<ipsec_settings><logfilesize>1000000</logfilesize></ipsec_settings>")
        self.run_module(changed=True, name="ipsec", state="absent")
        self.assertIsNone(self.stored())
        self.assertIn(RESTART, self.phpshell.call_args[0][0])

    def test_remove_empty(self):
        self.write_config("<ipsec_settings></ipsec_settings>")
        self.assertEqual(self.run_module(changed=True, name="ipsec", state="absent")["commands"], ["delete log_file_settings 'ipsec'"])
        self.assertIsNone(self.stored())
        self.phpshell.assert_not_called()

    def test_absent_when_missing(self):
        self.assertEqual(self.run_module(name="ipsec", state="absent")["commands"], [])
        self.assertFalse(os.path.exists(self.backup_file))
        self.phpshell.assert_not_called()

    def test_remove_unlisted_log(self):
        # Settings stored for a log that has no page in pfSense CE, as relayd_settings was before upgrade_config.inc removed it
        self.write_config("<relayd_settings><nentries>500</nentries><rotatecount>3</rotatecount></relayd_settings>")
        result = self.run_module(changed=True, _ansible_diff=True, name="relayd", state="absent")
        self.assertEqual(result["commands"], ["delete log_file_settings 'relayd'"])
        self.assertIsNone(self.stored("relayd_settings"))
        self.assertEqual(result["diff"], dict(before=dict(nentries="500", rotatecount="3"), after=dict()))
        self.assert_general_untouched()
        self.assertIn(RESTART, self.phpshell.call_args[0][0])

        os.remove(self.backup_file)
        self.run_module(name="relayd", state="absent")
        self.assertFalse(os.path.exists(self.backup_file))

    @parameterized.expand([("pkg-example.0",), ("a_b",)])
    def test_absent_unlisted_log_when_missing(self, name):
        self.assertEqual(self.run_module(name=name, state="absent")["commands"], [])
        self.assertFalse(os.path.exists(self.backup_file))

    def test_remove_all(self):
        self.write_config(
            "<ipsec_settings><cronorder>reverse</cronorder><nentries>2000</nentries></ipsec_settings>"
            "<dmesg.boot_settings></dmesg.boot_settings>"
            "<relayd_settings><format>raw</format></relayd_settings>"
            "<remoteserver>192.0.2.1</remoteserver>"
        )
        result = self.run_module(changed=True, _ansible_diff=True, name="all", state="absent")
        # In the order of the config: filter_settings comes first, from the general logging options of the fixture
        self.assertEqual(
            result["commands"],
            [
                "delete log_file_settings 'filter'",
                "delete log_file_settings 'ipsec'",
                "delete log_file_settings 'dmesg.boot'",
                "delete log_file_settings 'relayd'",
            ],
        )
        self.assertEqual([elt.tag for elt in self.syslog()], ["nentries", "reverse", "remoteserver"])
        self.assertEqual(
            ET.parse(self.tmp_file).findtext("revision/description"),
            "ansible pfsense_log_file_settings removed 'filter', 'ipsec', 'dmesg.boot', 'relayd'",
        )
        self.assertEqual(
            result["diff"],
            dict(
                before={
                    "filter": dict(nentries="100"),
                    "ipsec": dict(cronorder="reverse", nentries="2000"),
                    "dmesg.boot": dict(),
                    "relayd": dict(format="raw"),
                },
                after=dict(),
            ),
        )
        # No log had rotation settings: syslogd is left alone
        self.phpshell.assert_not_called()

        os.remove(self.backup_file)
        self.assertEqual(self.run_module(name="all", state="absent")["commands"], [])
        self.assertFalse(os.path.exists(self.backup_file))

    @parameterized.expand([("logfilesize", "1000000"), ("rotatecount", "0")])
    def test_remove_all_rotation_restarts_syslogd(self, field, value):
        self.write_config("<ipsec_settings><nentries>2000</nentries></ipsec_settings><relayd_settings><{0}>{1}</{0}></relayd_settings>".format(field, value))
        result = self.run_module(changed=True, name="all", state="absent")
        self.assertEqual(len(result["commands"]), 3)
        self.assertEqual(self.phpshell.call_count, 1)
        self.assertIn(RESTART, self.phpshell.call_args[0][0])

    def test_remove_all_keeps_other_elements(self):
        # Elements that are not the settings of a log: the general options, and tags that do not end with a log name and _settings
        syslog = "<nentries>50</nentries><_settings></_settings><Ipsec_settings></Ipsec_settings>"
        with open(self.tmp_file, "w") as config:
            config.write("<pfsense><version>24.0</version><syslog>{0}</syslog></pfsense>".format(syslog))
        self.assertEqual(self.run_module(name="all", state="absent")["commands"], [])
        self.assertEqual([elt.tag for elt in self.syslog()], ["nentries", "_settings", "Ipsec_settings"])
        self.assertFalse(os.path.exists(self.backup_file))

    def test_remove_all_check_mode(self):
        self.write_config("<ipsec_settings><rotatecount>7</rotatecount></ipsec_settings>")
        result = self.run_module(changed=True, _ansible_check_mode=True, name="all", state="absent")
        self.assertEqual(result["commands"], ["delete log_file_settings 'filter'", "delete log_file_settings 'ipsec'"])
        self.assertEqual(self.stored(), [("rotatecount", "7")])
        self.assertFalse(os.path.exists(self.backup_file))
        self.phpshell.assert_not_called()

    def test_all_present(self):
        msg = self.fail_module(name="all", nentries=100)
        self.assertTrue(msg.endswith(", userlog, got: all. Any log name is accepted with state=absent"), msg)
        self.assertFalse(os.path.exists(self.backup_file))

    def test_tag_with_a_dot(self):
        self.run_module(changed=True, name="dmesg.boot", nentries=1000)
        self.assertEqual(self.stored("dmesg.boot_settings"), [("nentries", "1000")])
        self.run_module(name="dmesg.boot", nentries=1000)
        self.run_module(changed=True, name="dmesg.boot", state="absent")
        self.assertIsNone(self.stored("dmesg.boot_settings"))

    def test_without_syslog_section(self):
        with open(self.tmp_file, "w") as config:
            config.write("<pfsense><version>24.0</version></pfsense>")
        self.run_module(changed=True, name="system", cronorder="forward")
        self.assertEqual(self.stored("system_settings"), [("cronorder", "forward")])

    def test_check_mode(self):
        self.write_config("<ipsec_settings><rotatecount>7</rotatecount></ipsec_settings>")
        result = self.run_module(changed=True, _ansible_check_mode=True, name="ipsec", rotatecount=3, nentries=2000)
        self.assertEqual(result["commands"], ["update log_file_settings 'ipsec' set nentries='2000', rotatecount='3'"])
        self.run_module(changed=True, _ansible_check_mode=True, name="ipsec", state="absent")
        self.run_module(changed=True, _ansible_check_mode=True, name="filter", nentries=2000)
        self.assertEqual(self.stored(), [("rotatecount", "7")])
        self.assertFalse(os.path.exists(self.backup_file))
        self.phpshell.assert_not_called()

    @parameterized.expand([("vpn_settings",), ("relayd",)])
    def test_invalid_name(self, name):
        # state=present accepts the logs whose page has the panel only
        self.write_config("<{0}_settings></{0}_settings>".format(name))
        msg = self.fail_module(name=name, nentries=100)
        self.assertTrue(msg.startswith("name must be one of: system, filter, dhcpd, "), msg)
        self.assertTrue(msg.endswith(", userlog, got: {0}. Any log name is accepted with state=absent".format(name)), msg)
        self.assertFalse(os.path.exists(self.backup_file))

    @parameterized.expand([("",), ("IPsec",), ("ipsec settings",), ("../ipsec",), ("ipsec/x",), ("ipsec\n",)])
    def test_invalid_name_absent(self, name):
        msg = self.fail_module(name=name, state="absent")
        self.assertEqual(msg, "name must be a log name made of lowercase letters, digits, '.', '_' and '-', got: {0}".format(name))
        self.assertFalse(os.path.exists(self.backup_file))

    @parameterized.expand(
        [
            (dict(nentries=4), "nentries must be an integer from 5 to 2000, or -1 to use the general setting"),
            (dict(nentries=2001), "nentries must be an integer from 5 to 2000, or -1 to use the general setting"),
            (dict(nentries=0), "nentries must be an integer from 5 to 2000, or -1 to use the general setting"),
            (dict(logfilesize=99999), "logfilesize must be an integer from 100000 to 2147483647, or -1 to use the general setting"),
            (dict(logfilesize=2**31), "logfilesize must be an integer from 100000 to 2147483647, or -1 to use the general setting"),
            (dict(rotatecount=100), "rotatecount must be an integer from 0 to 99, or -1 to use the general setting"),
            (dict(rotatecount=-2), "rotatecount must be an integer from 0 to 99, or -1 to use the general setting"),
        ]
    )
    def test_invalid_values(self, params, msg):
        self.assertEqual(self.fail_module(name="ipsec", **params), msg)
        self.assertFalse(os.path.exists(self.backup_file))

    def test_invalid_choice(self):
        self.assertIn("value of cronorder must be one of", self.fail_module(name="ipsec", cronorder="newest"))
