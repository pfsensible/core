# Copyright: (c) 2026, pfsensible.core contributors
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from base64 import b64decode, b64encode
from pathlib import Path
import xml.etree.ElementTree as ET

from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args
from ansible_collections.pfsensible.core.plugins.modules import pfsense_telegraf
from .pfsense_module import TestPFSenseModule


CONFIG_PATH = "installedpackages/telegraf/config"
INFLUXDB = dict(enable=True, telegraf_output=["influxdb"], influx_server="https://influx.example.com:8086", influx_db="pfsense")
RAW_CONFIG = '[[outputs.influxdb_v2]]\n  token = "sample-token"\n  bucket = "pfSense – metrics"\n'


class TestPFSenseTelegrafModule(TestPFSenseModule):
    module = pfsense_telegraf

    def setUp(self):
        super(TestPFSenseTelegrafModule, self).setUp()
        self.config_file = "pfsense_telegraf_config.xml"
        self.load_fixtures()

    def run_module(self, changed=False, **params):
        with set_module_args(params):
            return self.changed(changed)

    def telegraf_config(self):
        return ET.parse(self.tmp_file).find(CONFIG_PATH)

    def test_create_and_repeat(self):
        def apply_after_write(command):
            self.assertIn('require_once("/usr/local/pkg/telegraf.inc");', command)
            self.assertIn("telegraf_resync_config();", command)
            self.assertEqual(self.telegraf_config().findtext("telegraf_output"), "influxdb")
            return (0, "", "")

        self.phpshell.side_effect = apply_after_write
        params = dict(INFLUXDB, interval=15, shortname=True, haproxy_port=2201, influx_pass="sample-password")
        result = self.run_module(changed=True, **params)
        config = self.telegraf_config()
        self.assertEqual(config.findtext("enable"), "on")
        self.assertEqual(config.findtext("shortname"), "on")
        self.assertEqual(config.findtext("netstat_enable"), "")
        self.assertEqual(config.findtext("interval"), "15")
        self.assertEqual(config.findtext("haproxy_port"), "2201")
        self.assertEqual(b64decode(config.findtext("influx_pass")).decode(), params["influx_pass"])
        self.assertEqual(result["diff"]["after"]["influx_pass"], pfsense_telegraf.REDACTED)
        self.assertIn("influx_pass=" + pfsense_telegraf.REDACTED, result["commands"][0])
        self.phpshell.assert_called_once()

        self.phpshell.reset_mock()
        self.assertEqual(self.run_module(**params)["commands"], [])
        self.phpshell.assert_not_called()

    def test_partial_update_and_secret_redaction(self):
        self.run_module(changed=True, **INFLUXDB, shortname=True, influx_pass="old-password", telegraf_raw_config=RAW_CONFIG)
        config = self.telegraf_config()
        self.assertEqual(b64decode(config.findtext("telegraf_raw_config")).decode(), RAW_CONFIG)
        self.phpshell.reset_mock()

        result = self.run_module(changed=True, influx_pass="new-password", shortname=False)
        config = self.telegraf_config()
        self.assertEqual(config.findtext("enable"), "on")
        self.assertEqual(config.findtext("shortname"), "")
        self.assertEqual(config.findtext("telegraf_output"), "influxdb")
        self.assertEqual(config.findtext("influx_server"), INFLUXDB["influx_server"])
        self.assertEqual(b64decode(config.findtext("telegraf_raw_config")).decode(), RAW_CONFIG)
        self.assertEqual(result["diff"]["before"]["influx_pass"], "(previous value)")
        self.assertIn("shortname=False", result["commands"][0])
        for secret in ("old-password", "new-password", RAW_CONFIG):
            self.assertNotIn(secret, str(result))
            self.assertNotIn(b64encode(secret.encode()).decode(), str(result))

        self.run_module(changed=True, enable=False, telegraf_output=[], telegraf_raw_config="", influx_pass="")
        config = self.telegraf_config()
        for field in ("enable", "telegraf_output", "telegraf_raw_config", "influx_pass"):
            self.assertEqual(config.findtext(field), "")
        self.assertEqual(config.findtext("influx_db"), "pfsense")
        self.run_module(enable=False, telegraf_output=[], telegraf_raw_config="", influx_pass="")

    def test_check_mode_with_custom_output(self):
        before = Path(self.tmp_file).read_bytes()
        result = self.run_module(changed=True, _ansible_check_mode=True, enable=True, telegraf_output=[], telegraf_raw_config=RAW_CONFIG)
        self.assertEqual(result["diff"]["after"]["enable"], "on")
        self.assertEqual(result["diff"]["after"]["telegraf_raw_config"], pfsense_telegraf.REDACTED)
        self.assertEqual(Path(self.tmp_file).read_bytes(), before)
        self.phpshell.assert_not_called()

    def test_update_existing_package_settings(self):
        tree = ET.parse(self.tmp_file)
        telegraf = ET.SubElement(tree.find("installedpackages"), "telegraf")
        config = ET.SubElement(telegraf, "config")
        for field, value in {
            "enable": "on",
            "telegraf_output": "graphite",
            "graphite_server": "graphite.example.com:2003",
            "haproxy_enable": "on",
            "extra_setting": "retained",
        }.items():
            ET.SubElement(config, field).text = value
        tree.write(self.tmp_file, encoding="utf-8")

        self.run_module(changed=True, graphite_timeout=5, haproxy_enable=False)
        config = self.telegraf_config()
        self.assertEqual(config.findtext("telegraf_output"), "graphite")
        self.assertEqual(config.findtext("graphite_server"), "graphite.example.com:2003")
        self.assertEqual(config.findtext("graphite_timeout"), "5")
        self.assertEqual(config.findtext("haproxy_enable"), "")
        self.assertEqual(config.findtext("extra_setting"), "retained")
        self.run_module(graphite_timeout=5, haproxy_enable=False)

    def test_invalid_settings_preserve_config(self):
        before = Path(self.tmp_file).read_bytes()
        cases = [
            ("at most one built-in output", dict(telegraf_output=["influxdb", "graphite"])),
            ("requires influx_server, influx_db", dict(enable=True, telegraf_output=["influxdb"])),
            ("interval must be a positive integer", dict(interval=-1)),
            ("haproxy_port must be between 1 and 65535", dict(haproxy_port=65536)),
        ]
        for message, params in cases:
            with self.subTest(params=params), set_module_args(params):
                self.assertIn(message, self.failed()["msg"])
        self.assertEqual(Path(self.tmp_file).read_bytes(), before)
        self.phpshell.assert_not_called()

    def test_no_options(self):
        self.run_module()
        self.assertIsNone(self.telegraf_config())
        self.phpshell.assert_not_called()

    def test_package_missing(self):
        Path(self.tmp_file).write_text("<pfsense><version>24.0</version></pfsense>", encoding="utf-8")
        with set_module_args(dict(enable=False)):
            self.assertIn("Unable to find package Telegraf", self.failed()["msg"])
        self.phpshell.assert_not_called()
