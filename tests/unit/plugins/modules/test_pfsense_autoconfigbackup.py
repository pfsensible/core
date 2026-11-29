# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import os
import xml.etree.ElementTree as ET

from parameterized import parameterized

from ansible_collections.community.internal_test_tools.tests.unit.compat.mock import patch
from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args
from ansible_collections.pfsensible.core.plugins.modules import pfsense_autoconfigbackup
from .pfsense_module import TestPFSenseModule


PASSWORD = "acb-test-password"
DEVICE_KEY = "0123456789abcdef" * 4
REDACTED = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"
EXECACB = "/usr/local/sbin/execacb.php"
BACKUP_JOB = "/usr/bin/nice -n20 /usr/local/bin/php /usr/local/sbin/execacb.php"
UPLOAD_JOB = "/usr/bin/nice -n20 /usr/local/bin/php /usr/local/sbin/acbupload.php"
CRON_FIELDS = ("minute", "hour", "mday", "month", "wday", "who", "command")

SCHEDULE = dict(frequency="cron", minute="44", hour="0", day="*", month="*", dow="*")
STORED_SCHEDULE = "<frequency>cron</frequency><minute>44</minute><hour>0</hour><day>*</day><month>*</month><dow>*</dow>"


def cron_item(command, schedule):
    """a cron job as install_cron_job() stores it, from its schedule (minute hour day month weekday)"""
    values = tuple(schedule.split()) + ("root", command)
    return "<item>{0}</item>".format("".join("<{0}>{1}</{0}>".format(field, value) for field, value in zip(CRON_FIELDS, values)))


class TestPFSenseAutoConfigBackupModule(TestPFSenseModule):
    module = pfsense_autoconfigbackup

    def setUp(self):
        super(TestPFSenseAutoConfigBackupModule, self).setUp()
        self.phpshell.side_effect = self.run_php
        mock_script = patch.object(pfsense_autoconfigbackup.PFSenseAutoConfigBackupModule, "_upload_script_exists", return_value=False)
        self.upload_script = mock_script.start()
        self.addCleanup(mock_script.stop)

    def run_php(self, cmd):
        """what the module's PHP does to the cron jobs (setup_ACB() and install_cron_job() in pfSense)"""
        config = ET.parse(self.tmp_file)
        acb = {child.tag: child.text or "" for child in config.find("system/acb")}

        def number(field):
            value = acb.get(field, "")
            return value if value.isdigit() else "*"

        jobs = [(BACKUP_JOB, acb.get("frequency") == "cron", (acb.get("minute", "0"), number("hour"), number("day"), number("month"), number("dow")))]
        if self.upload_script.return_value:
            jobs.append((UPLOAD_JOB, acb.get("enable") == "yes", ("*",) * 5))
        cron = config.find("cron")
        if cron is None:
            cron = ET.SubElement(config.getroot(), "cron")
        for command, active, schedule in jobs:
            item = next((item for item in cron.findall("item") if command in (item.findtext("command") or "")), None)
            if not active:
                if item is not None:
                    cron.remove(item)
                continue
            values = dict(zip(CRON_FIELDS, schedule + ("root", command)))
            if item is None:
                item = ET.SubElement(cron, "item")
            elif self.php_equal_job(dict((child.tag, child.text or "") for child in item), values):
                # install_cron_job() keeps a job that is == to the wanted one
                continue
            for child in list(item):
                item.remove(child)
            for field in CRON_FIELDS:
                ET.SubElement(item, field).text = values[field]
        config.write(self.tmp_file)
        return (0, "", "")

    @staticmethod
    def php_equal_job(stored, wanted):
        """PHP's == on two jobs: the same fields, and values equal as strings, or as numbers for digits ("05" == "5")"""
        if set(stored) != set(wanted):
            return False
        return all(stored[f] == wanted[f] or (stored[f].isdigit() and wanted[f].isdigit() and int(stored[f]) == int(wanted[f])) for f in wanted)

    def run_module(self, changed=False, **params):
        with set_module_args(params):
            return self.changed(changed)

    def write_config(self, acb, cron=""):
        with open(self.tmp_file, "w") as config:
            config.write("<pfsense><version>24.0</version><system><hostname>pfsense</hostname>{0}</system><cron>{1}</cron></pfsense>".format(acb, cron))

    def cron_jobs(self):
        """the stored cron jobs, by command"""
        return dict(
            (item.findtext("command"), " ".join(item.findtext(field) for field in CRON_FIELDS[:5])) for item in ET.parse(self.tmp_file).findall("cron/item")
        )

    def acb_config(self):
        return ET.parse(self.tmp_file).find("system/acb")

    def stored(self):
        return {child.tag: child.text or "" for child in self.acb_config()}

    def test_enable_cron_and_repeat(self):
        self.write_config("")
        params = dict(SCHEDULE, enable=True, numman=20, reverse=True, encryption_password=PASSWORD)
        result = self.run_module(changed=True, **params)
        self.assertEqual(self.stored(), dict(SCHEDULE, enable="yes", numman="20", reverse="yes", encryption_password=PASSWORD))
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/hostname"), "pfsense")
        self.assertNotIn(PASSWORD, repr(result))
        self.assertIn(EXECACB, self.phpshell.call_args[0][0])
        self.assertEqual(self.run_module(**params)["commands"], [])

    def test_enable_with_stored_password(self):
        self.write_config(
            "<acb><enable></enable><frequency>cron</frequency><minute>44</minute><hour>0</hour>"
            "<encryption_password>{0}</encryption_password><device_key>{1}</device_key></acb>".format(PASSWORD, DEVICE_KEY),
            cron_item(BACKUP_JOB, "44 0 * * *"),
        )
        result = self.run_module(changed=True, enable=True, _ansible_diff=True)
        self.assertEqual(result["commands"], ["update autoconfigbackup acb set enable=True"])
        self.assertEqual(self.stored()["enable"], "yes")
        self.assertEqual(self.stored()["encryption_password"], PASSWORD)
        self.assertEqual(self.stored()["device_key"], DEVICE_KEY)
        for secret in (PASSWORD, DEVICE_KEY):
            self.assertNotIn(secret, repr(result))

    def test_disable_retains_settings(self):
        self.run_module(changed=True, enable=True, encryption_password=PASSWORD, **SCHEDULE)
        result = self.run_module(changed=True, enable=False)
        self.assertEqual(result["commands"], ["update autoconfigbackup acb set enable=False"])
        self.assertEqual(self.stored()["enable"], "")
        self.assertEqual(self.stored()["encryption_password"], PASSWORD)
        self.assertEqual(self.stored()["minute"], "44")

    def test_change_password(self):
        self.run_module(changed=True, enable=True, encryption_password=PASSWORD, **SCHEDULE)
        new_password = "acb-rotated-password"
        result = self.run_module(changed=True, encryption_password=new_password, _ansible_diff=True)
        for password in (PASSWORD, new_password):
            self.assertNotIn(password, repr(result))
        self.assertEqual(result["diff"]["before"]["encryption_password"], REDACTED)
        self.assertEqual(result["diff"]["after"]["encryption_password"], REDACTED)
        self.assertEqual(self.stored()["encryption_password"], new_password)

    def test_every_change_frequency(self):
        self.run_module(changed=True, enable=True, encryption_password=PASSWORD, frequency="every")
        self.assertEqual(self.stored()["frequency"], "every")
        self.assertIn(EXECACB, self.phpshell.call_args[0][0])

    def test_check_mode(self):
        result = self.run_module(changed=True, enable=True, encryption_password=PASSWORD, _ansible_check_mode=True, **SCHEDULE)
        self.assertNotIn(PASSWORD, repr(result))
        self.assertIsNone(self.acb_config())
        self.assertFalse(os.path.exists(self.backup_file))
        self.phpshell.assert_not_called()

    def test_untouched_configuration(self):
        self.run_module()
        self.run_module(enable=False)
        self.run_module(reverse=False)
        self.assertFalse(os.path.exists(self.backup_file))
        self.phpshell.assert_not_called()

    def test_require_password_to_enable(self):
        with set_module_args(dict(SCHEDULE, enable=True)):
            self.assertIn("encryption_password is required", self.failed()["msg"])
        self.assertFalse(os.path.exists(self.backup_file))

    def test_random_minute_for_cron(self):
        self.run_module(changed=True, frequency="cron", hour="0")
        minute = self.stored()["minute"]
        self.assertTrue(1 <= int(minute) <= 59)
        self.run_module(frequency="cron", hour="0")
        self.assertEqual(self.stored()["minute"], minute)

    def test_new_device_key_when_enabling(self):
        self.run_module(changed=True, enable=True, encryption_password=PASSWORD, **SCHEDULE)
        self.assertIn("$new_key = true;", self.phpshell.call_args[0][0])
        self.assertIn('write_config("AutoConfigBackup settings updated");', self.phpshell.call_args[0][0])
        self.run_module(changed=True, hint="firewall")
        self.assertIn("$new_key = false;", self.phpshell.call_args[0][0])

    def test_legacy_passwords_redacted(self):
        self.write_config(
            "<acb><enable>yes</enable><encryption_password>{0}</encryption_password>"
            "<gold_password>gold-portal-secret</gold_password>"
            "<gold_encryption_password>gold-encryption-secret</gold_encryption_password></acb>".format(PASSWORD)
        )
        result = self.run_module(changed=True, hint="firewall", _ansible_diff=True)
        for secret in (PASSWORD, "gold-portal-secret", "gold-encryption-secret"):
            self.assertNotIn(secret, repr(result))
        self.assertEqual(result["diff"]["after"]["gold_password"], REDACTED)

    def test_settings_change_installs_jobs(self):
        """the cron jobs of new settings are logged with them"""
        self.upload_script.return_value = True
        self.write_config("")
        result = self.run_module(changed=True, enable=True, encryption_password=PASSWORD, **SCHEDULE)
        self.assertTrue(result["commands"][0].endswith(", backup_job=installed, upload_job=installed"))
        self.assertEqual(self.cron_jobs(), {BACKUP_JOB: "44 0 * * *", UPLOAD_JOB: "* * * * *"})
        result = self.run_module(changed=True, minute="45", _ansible_diff=True)
        self.assertEqual(result["commands"], ["update autoconfigbackup acb set minute='45', backup_job=updated"])
        self.assertEqual((result["diff"]["before"]["backup_job"], result["diff"]["after"]["backup_job"]), ("44 0 * * *", "45 0 * * *"))
        self.assertEqual(self.cron_jobs(), {BACKUP_JOB: "45 0 * * *", UPLOAD_JOB: "* * * * *"})
        self.assertEqual(self.run_module(minute="45")["commands"], [])

    def test_missing_backup_job(self):
        """the settings stay the same and the backup job is missing: the module installs it, as a save in the web GUI does"""
        self.write_config("<acb><enable>yes</enable>{0}<encryption_password>{1}</encryption_password></acb>".format(STORED_SCHEDULE, PASSWORD))
        result = self.run_module(changed=True, enable=True, _ansible_diff=True)
        self.assertEqual(result["commands"], ["update autoconfigbackup acb set backup_job=installed"])
        self.assertNotIn("backup_job", result["diff"]["before"])
        self.assertEqual(result["diff"]["after"]["backup_job"], "44 0 * * *")
        self.assertNotIn(PASSWORD, repr(result))
        self.assertIn(EXECACB, self.phpshell.call_args[0][0])
        self.assertEqual(self.cron_jobs(), {BACKUP_JOB: "44 0 * * *"})
        self.assertEqual(self.run_module(enable=True)["commands"], [])

    def test_missing_upload_job(self):
        """the backups are enabled and the upload job is missing: the module installs it"""
        self.upload_script.return_value = True
        self.write_config("<acb><enable>yes</enable><frequency>every</frequency><encryption_password>{0}</encryption_password></acb>".format(PASSWORD))
        result = self.run_module(changed=True, frequency="every", _ansible_diff=True)
        self.assertEqual(result["commands"], ["update autoconfigbackup acb set upload_job=installed"])
        self.assertEqual(result["diff"]["after"]["upload_job"], "* * * * *")
        self.assertEqual(self.cron_jobs(), {UPLOAD_JOB: "* * * * *"})
        self.assertEqual(self.run_module(frequency="every")["commands"], [])

    def test_no_upload_script(self):
        """without its script, the PHP installs no upload job: a missing one is no change"""
        self.write_config("<acb><enable>yes</enable><frequency>every</frequency><encryption_password>{0}</encryption_password></acb>".format(PASSWORD))
        self.run_module(enable=True)
        self.assertFalse(os.path.exists(self.backup_file))
        self.phpshell.assert_not_called()

    def test_different_backup_job(self):
        """a backup job with another schedule than the settings is updated"""
        acb = "<acb><enable>yes</enable>{0}<encryption_password>{1}</encryption_password></acb>".format(STORED_SCHEDULE, PASSWORD)
        self.write_config(acb, cron_item(BACKUP_JOB, "10 0 * * *"))
        result = self.run_module(changed=True, hour="0", _ansible_diff=True)
        self.assertEqual(result["commands"], ["update autoconfigbackup acb set backup_job=updated"])
        self.assertEqual((result["diff"]["before"]["backup_job"], result["diff"]["after"]["backup_job"]), ("10 0 * * *", "44 0 * * *"))
        self.assertEqual(self.cron_jobs(), {BACKUP_JOB: "44 0 * * *"})

    def test_job_equal_for_php(self):
        """install_cron_job() keeps a job whose numbers PHP finds equal ("00" == "0"): it is no change, now and on the next run"""
        acb = "<acb><enable>yes</enable>{0}<encryption_password>{1}</encryption_password></acb>".format(STORED_SCHEDULE, PASSWORD)
        self.write_config(acb, cron_item(BACKUP_JOB, "44 0 * * *"))
        result = self.run_module(changed=True, hour="00")
        self.assertEqual(result["commands"], ["update autoconfigbackup acb set hour='00'"])
        self.assertEqual(self.cron_jobs(), {BACKUP_JOB: "44 0 * * *"})
        self.assertEqual(self.run_module(hour="00")["commands"], [])

    def test_job_with_other_fields(self):
        """a job without the fields install_cron_job() stores, or for another user, is updated"""
        acb = "<acb><enable>yes</enable>{0}<encryption_password>{1}</encryption_password></acb>".format(STORED_SCHEDULE, PASSWORD)
        job = cron_item(BACKUP_JOB, "44 0 * * *")
        for stored in (job.replace("<who>root</who>", ""), job.replace("<who>root</who>", "<who>nobody</who>")):
            with self.subTest(stored=stored):
                self.write_config(acb, stored)
                result = self.run_module(changed=True, hour="0")
                self.assertEqual(result["commands"], ["update autoconfigbackup acb set backup_job=updated"])
                self.assertEqual(self.run_module(hour="0")["commands"], [])

    def test_left_over_jobs(self):
        """jobs the settings do not need are removed: the backup job without the cron frequency, the upload job when disabled"""
        self.upload_script.return_value = True
        acb = "<acb><enable></enable><frequency>every</frequency><encryption_password>{0}</encryption_password></acb>".format(PASSWORD)
        self.write_config(acb, cron_item(BACKUP_JOB, "44 0 * * *") + cron_item(UPLOAD_JOB, "* * * * *") + cron_item("/usr/bin/true", "1 2 * * *"))
        result = self.run_module(changed=True, enable=False, _ansible_diff=True)
        self.assertEqual(result["commands"], ["update autoconfigbackup acb set backup_job=removed, upload_job=removed"])
        self.assertEqual(result["diff"]["before"]["upload_job"], "* * * * *")
        self.assertNotIn("upload_job", result["diff"]["after"])
        self.assertEqual(self.cron_jobs(), {"/usr/bin/true": "1 2 * * *"})

    def test_missing_job_check_mode(self):
        """in check mode, a missing job is reported and nothing is written"""
        self.write_config("<acb><enable>yes</enable>{0}<encryption_password>{1}</encryption_password></acb>".format(STORED_SCHEDULE, PASSWORD))
        result = self.run_module(changed=True, enable=True, _ansible_check_mode=True)
        self.assertEqual(result["commands"], ["update autoconfigbackup acb set backup_job=installed"])
        self.assertFalse(os.path.exists(self.backup_file))
        self.phpshell.assert_not_called()

    @parameterized.expand(
        [
            ("minute", dict(minute="5;reboot")),
            ("minute", dict(minute="0")),
            ("hour", dict(hour="0 *")),
            ("hour", dict(hour="*/6")),
            ("dow", dict(dow="mon")),
            ("day", dict(day="1,15")),
            ("numman", dict(numman=51)),
            ("numman", dict(numman=-1)),
            ("numman", dict(numman=True)),
            ("hint", dict(hint="a" * 256)),
            ("encryption_password", dict(encryption_password="short")),
        ]
    )
    def test_invalid_option(self, option, params):
        with set_module_args(params):
            result = self.failed()
        self.assertIn(option, result["msg"])
        self.assertFalse(os.path.exists(self.backup_file))
