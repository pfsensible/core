# Copyright: (c) 2018, Frederic Bor <frederic.bor@wanadoo.fr>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import xml.etree.ElementTree as ET

from ansible_collections.pfsensible.core.plugins.modules import pfsense_setup
from .pfsense_module import TestPFSenseModule
from ansible_collections.community.internal_test_tools.tests.unit.compat.mock import patch
from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args


class TestPFSenseSetupModule(TestPFSenseModule):
    module = pfsense_setup

    def __init__(self, *args, **kwargs):
        super(TestPFSenseSetupModule, self).__init__(*args, **kwargs)
        self.config_file = "pfsense_setup_config.xml"

    @staticmethod
    def get_args_fields():
        """return params fields"""
        fields = ["hostname", "domain", "dns_addresses", "dns_hostnames", "dns_gateways", "dnsallowoverride", "dnslocalhost", "timezone"]
        fields += ["timeservers", "language", "webguicss", "webguifixedmenu", "webguihostnamemenu", "dashboardcolumns", "interfacessort"]
        fields += ["dashboardavailablewidgetspanel", "systemlogsfilterpanel", "systemlogsmanagelogpanel", "statusmonitoringsettingspanel"]
        fields += ["requirestatefilter", "webguileftcolumnhyper", "disablealiaspopupdetail", "roworderdragging", "logincss", "loginshowhost"]
        return fields

    def setUp(self):
        """mocking up"""

        super(TestPFSenseSetupModule, self).setUp()
        self.php.return_value = "192.168.1.0/24 192.168.240.0/24 2001::/64"

        # Remove validate command for webguicss which references files on the pfSense instance
        self.mock_validate_webguicss = patch.dict(
            "ansible_collections.pfsensible.core.plugins.modules.pfsense_setup.SETUP_ARG_ROUTE", dict(webguicss=dict(parse=pfsense_setup.p2o_webguicss))
        )
        self.mock_validate_webguicss.start()

        self.mock_run_command = patch("ansible.module_utils.basic.AnsibleModule.run_command")
        self.run_command = self.mock_run_command.start()
        self.run_command.return_value = (0, "", "")

    def tearDown(self):
        """mocking down"""
        super(TestPFSenseSetupModule, self).tearDown()

        self.mock_validate_webguicss.stop()
        self.run_command.stop()

    ##############
    # tests utils
    #
    def get_target_elt(self, obj, absent=False, module_result=None):
        """get the generated xml definition"""
        return self.assert_find_xml_elt(self.xml_result, "system")

    def check_target_elt(self, obj, target_elt):
        """test the xml definition of setup elt"""
        webgui_elt = self.assert_find_xml_elt(target_elt, "webgui")

        def check_param(param, elt):
            if obj.get(param) is not None:
                self.assert_xml_elt_equal(elt, param, obj[param])

        def check_bool_param(param, elt):
            if obj.get(param) is not None:
                if obj[param]:
                    self.assert_xml_elt_is_none_or_empty(elt, param)
                else:
                    self.assert_not_find_xml_elt(elt, param)

        check_param("hostname", target_elt)
        check_param("domain", target_elt)
        check_bool_param("dnsallowoverride", target_elt)
        check_param("dnslocalhost", target_elt)
        check_param("timezone", target_elt)
        check_param("timeservers", target_elt)
        check_param("language", target_elt)

        if obj.get("webguicss") is not None:
            self.assert_xml_elt_equal(webgui_elt, "webguicss", obj["webguicss"] + ".css")

        self.check_param_bool(obj, webgui_elt, "webguifixedmenu", value_true="fixed")
        check_param("webguihostnamemenu", webgui_elt)
        check_param("dashboardcolumns", webgui_elt)
        check_bool_param("interfacessort", webgui_elt)
        check_bool_param("dashboardavailablewidgetspanel", webgui_elt)
        check_bool_param("systemlogsfilterpanel", webgui_elt)
        check_bool_param("systemlogsmanagelogpanel", webgui_elt)
        check_bool_param("statusmonitoringsettingspanel", webgui_elt)
        check_bool_param("requirestatefilter", webgui_elt)
        check_bool_param("webguileftcolumnhyper", webgui_elt)
        check_bool_param("disablealiaspopupdetail", webgui_elt)
        check_bool_param("roworderdragging", webgui_elt)
        check_bool_param("loginshowhost", webgui_elt)
        check_param("logincss", webgui_elt)

        # TODO: check dns_addresses, dns_hostnames, dns_gateways

    ##############
    # tests
    #
    def test_setup_hostname(self):
        """test setup hostname"""
        setup = dict(hostname="acme")
        command = "update setup general set hostname='acme'"
        self.do_module_test(setup, command=command, state=None)

    def test_setup_hostname_invalid(self):
        """test setup hostname"""
        setup = dict(hostname="acme.corp.com")
        msg = "A valid hostname is specified, but the domain name part should be omitted"
        self.do_module_test(setup, msg=msg, state=None, failed=True)

    def test_setup_hostname_invalid2(self):
        """test setup hostname"""
        setup = dict(hostname="(invalid)")
        msg = "The hostname can only contain the characters A-Z, 0-9 and '-'. It may not start or end with '-'"
        self.do_module_test(setup, msg=msg, state=None, failed=True)

    def test_setup_domain(self):
        """test setup domain"""
        setup = dict(domain="corp.com")
        command = "update setup general set domain='corp.com'"
        self.do_module_test(setup, command=command, state=None)

    def test_setup_domain_invalid(self):
        """test setup domain"""
        setup = dict(domain="@invalid.com")
        msg = "The domain may only contain the characters a-z, 0-9, '-' and '.'"
        self.do_module_test(setup, msg=msg, state=None, failed=True)

    def test_setup_dnsallowoverride(self):
        """test setup general"""
        setup = dict(dnsallowoverride=False)
        command = "update setup general set dnsallowoverride=False"
        self.do_module_test(setup, command=command, state=None)

    def test_setup_dnslocalhost(self):
        """test setup dnslocalhost"""
        setup = dict(dnslocalhost="remote")
        command = "update setup general set dnslocalhost='remote'"
        self.do_module_test(setup, command=command, state=None)

    def test_setup_webguifixedmenu(self):
        """test setup webguifixedmenu"""
        setup = dict(webguifixedmenu=True)
        command = "update setup general set webguifixedmenu=True"
        self.do_module_test(setup, command=command, state=None)

    def test_setup_webgui_false_is_idempotent_when_options_are_absent(self):
        self.load_fixtures()
        with set_module_args(dict(interfacessort=False, webguifixedmenu=False)):
            self.assertEqual(self.changed(False)["commands"], [])
        self.phpshell.assert_not_called()

    def test_setup_disables_enabled_webgui_options(self):
        options = (
            "dashboardavailablewidgetspanel",
            "disablealiaspopupdetail",
            "interfacessort",
            "loginshowhost",
            "requirestatefilter",
            "roworderdragging",
            "statusmonitoringsettingspanel",
            "systemlogsfilterpanel",
            "systemlogsmanagelogpanel",
            "webguifixedmenu",
            "webguileftcolumnhyper",
        )
        self.load_fixtures()
        tree = ET.parse(self.tmp_file)
        webgui = tree.find("system/webgui")
        for option in options:
            ET.SubElement(webgui, option).text = "fixed" if option == "webguifixedmenu" else None
        ET.SubElement(webgui, "nohttpreferercheck")
        tree.write(self.tmp_file)

        params = dict.fromkeys(options, False)
        params["dashboardcolumns"] = 3
        with set_module_args(params):
            result = self.changed(True)
        for option in options:
            self.assertIn(option, result["diff"]["before"]["webgui"])
            self.assertNotIn(option, result["diff"]["after"]["webgui"])
            self.assertIn(f"{option}=False", result["commands"][0])
        webgui = ET.parse(self.tmp_file).find("system/webgui")
        self.assertEqual(webgui.findtext("protocol"), "http")
        self.assertEqual(webgui.findtext("dashboardcolumns"), "3")
        self.assertIsNotNone(webgui.find("nohttpreferercheck"))
        for option in options:
            self.assertIsNone(webgui.find(option))
        with set_module_args(params):
            self.assertEqual(self.changed(False)["commands"], [])

    def test_setup_applies_webgui_options_when_section_is_absent(self):
        self.load_fixtures()
        tree = ET.parse(self.tmp_file)
        system = tree.find("system")
        system.remove(system.find("webgui"))
        tree.write(self.tmp_file)

        with set_module_args(dict(interfacessort=False, webguiport=0)):
            self.assertEqual(self.changed(False)["commands"], [])
        with set_module_args(dict(interfacessort=False, dashboardcolumns=3)):
            result = self.changed(True)
        self.assertEqual(result["diff"]["after"]["webgui"], {"dashboardcolumns": "3"})

    def test_setup_interfacessort(self):
        """test setup interfacessort"""
        setup = dict(interfacessort=True)
        command = "update setup general set interfacessort=True"
        self.do_module_test(setup, command=command, state=None)

    def test_setup_dashboardavailablewidgetspanel(self):
        """test setup dashboardavailablewidgetspanel"""
        setup = dict(dashboardavailablewidgetspanel=True)
        command = "update setup general set dashboardavailablewidgetspanel=True"
        self.do_module_test(setup, command=command, state=None)

    def test_setup_systemlogsfilterpanel(self):
        """test setup systemlogsfilterpanel"""
        setup = dict(systemlogsfilterpanel=True)
        command = "update setup general set systemlogsfilterpanel=True"
        self.do_module_test(setup, command=command, state=None)

    def test_setup_systemlogsmanagelogpanel(self):
        """test setup systemlogsmanagelogpanel"""
        setup = dict(systemlogsmanagelogpanel=True)
        command = "update setup general set systemlogsmanagelogpanel=True"
        self.do_module_test(setup, command=command, state=None)

    def test_setup_statusmonitoringsettingspanel(self):
        """test setup statusmonitoringsettingspanel"""
        setup = dict(statusmonitoringsettingspanel=True)
        command = "update setup general set statusmonitoringsettingspanel=True"
        self.do_module_test(setup, command=command, state=None)

    def test_setup_requirestatefilter(self):
        """test setup requirestatefilter"""
        setup = dict(requirestatefilter=True)
        command = "update setup general set requirestatefilter=True"
        self.do_module_test(setup, command=command, state=None)

    def test_setup_webguileftcolumnhyper(self):
        """test setup webguileftcolumnhyper"""
        setup = dict(webguileftcolumnhyper=True)
        command = "update setup general set webguileftcolumnhyper=True"
        self.do_module_test(setup, command=command, state=None)

    def test_setup_disablealiaspopupdetail(self):
        """test setup disablealiaspopupdetail"""
        setup = dict(disablealiaspopupdetail=True)
        command = "update setup general set disablealiaspopupdetail=True"
        self.do_module_test(setup, command=command, state=None)

    def test_setup_roworderdragging(self):
        """test setup roworderdragging"""
        setup = dict(roworderdragging=True)
        command = "update setup general set roworderdragging=True"
        self.do_module_test(setup, command=command, state=None)

    def test_setup_loginshowhost(self):
        """test setup loginshowhost"""
        setup = dict(loginshowhost=True)
        command = "update setup general set loginshowhost=True"
        self.do_module_test(setup, command=command, state=None)

    def test_setup_language(self):
        """test setup language"""
        setup = dict(language="fr_FR")
        command = "update setup general set language='fr_FR'"
        self.do_module_test(setup, command=command, state=None)

    def test_setup_timeservers(self):
        """test setup timeservers"""
        setup = dict(timeservers="1.2.3.4 0.pool.ntp.org")
        command = "update setup general set timeservers='1.2.3.4 0.pool.ntp.org'"
        self.do_module_test(setup, command=command, state=None)

    def test_setup_timezone(self):
        """test setup timezone"""
        setup = dict(timezone="Europe/Paris")
        command = "update setup general set timezone='Europe/Paris'"
        self.do_module_test(setup, command=command, state=None)

    def test_setup_webguicss(self):
        """test setup webguicss"""
        setup = dict(webguicss="pfSense-dark")
        command = "update setup general set webguicss='pfSense-dark'"
        self.do_module_test(setup, command=command, state=None)

    def test_setup_webguihostnamemenu(self):
        """test setup webguihostnamemenu"""
        setup = dict(webguihostnamemenu="fqdn")
        command = "update setup general set webguihostnamemenu='fqdn'"
        self.do_module_test(setup, command=command, state=None)

    def test_setup_dashboardcolumns(self):
        """test setup dashboardcolumns"""
        setup = dict(dashboardcolumns="3")
        command = "update setup general set dashboardcolumns='3'"
        self.do_module_test(setup, command=command, state=None)

    def test_setup_dashboardcolumns_invalid(self):
        """test setup dashboardcolumns"""
        setup = dict(dashboardcolumns="0")
        msg = "The submitted Dashboard Columns value is invalid."
        self.do_module_test(setup, msg=msg, state=None, failed=True)

    def test_setup_logincss(self):
        """test setup logincss"""
        setup = dict(logincss="ff0000")
        command = "update setup general set logincss='ff0000'"
        self.do_module_test(setup, command=command, state=None)

    def test_setup_logincss_invalid(self):
        msg = "logincss must contain six hexadecimal digits with an optional trailing semicolon."
        for value in ("gg0000", "1e3f75;;", "+12345", "1e3f75\n"):
            with self.subTest(value=value):
                self.do_module_test(dict(logincss=value), msg=msg, state=None, failed=True)

    def test_setup_logincss_dark_blue_uses_pfsense_form(self):
        self.load_fixtures()
        with set_module_args(dict(logincss="1e3f75")):
            result = self.changed(True)
        self.assertEqual(result["diff"]["after"]["webgui"]["logincss"], "1e3f75;")
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/webgui/logincss"), "1e3f75;")
        for value in ("1e3f75", "1e3f75;"):
            with self.subTest(value=value), set_module_args(dict(logincss=value)):
                self.assertEqual(self.changed(False)["commands"], [])

    def test_setup_logincss_preserves_equivalent_saved_value(self):
        self.load_fixtures()
        tree = ET.parse(self.tmp_file)
        ET.SubElement(tree.find("system/webgui"), "logincss").text = "1e3f75"
        tree.write(self.tmp_file)
        with set_module_args(dict(logincss="1e3f75;", _ansible_check_mode=True)):
            self.assertEqual(self.changed(False)["commands"], [])
        self.phpshell.assert_not_called()

    def test_setup_consolebell(self):
        """test setup consolebell: off (never saved in the fixture), again (no change), then on"""
        self.load_fixtures()
        with set_module_args(dict(consolebell=False)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set consolebell='disabled'"])
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/consolebell"), "disabled")
        cmd = self.phpshell.call_args[0][0]
        self.assertIn("set_single_sysctl('kern.vt.enable_bell', '0');", cmd)
        self.assertNotIn("activate_powerd();", cmd)
        self.phpshell.reset_mock()
        with set_module_args(dict(consolebell=False)):
            self.assertEqual(self.changed(False)["commands"], [])
        self.phpshell.assert_not_called()
        with set_module_args(dict(consolebell=True)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set consolebell='enabled'"])
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/consolebell"), "enabled")
        self.assertIn("set_single_sysctl('kern.vt.enable_bell', '1');", self.phpshell.call_args[0][0])

    def test_setup_powerd(self):
        """test setup powerd: on, again (no change), a mode, then off"""
        self.load_fixtures()
        with set_module_args(dict(powerd_enable=False)):
            self.assertEqual(self.changed(False)["commands"], [])
        with set_module_args(dict(powerd_enable=True)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set powerd_enable=True"])
        self.assertIsNotNone(ET.parse(self.tmp_file).find("system/powerd_enable"))
        cmd = self.phpshell.call_args[0][0]
        self.assertIn("activate_powerd();", cmd)
        self.assertNotIn("set_single_sysctl(", cmd)
        self.phpshell.reset_mock()
        with set_module_args(dict(powerd_enable=True, powerd_ac_mode="hadp")):
            self.assertEqual(self.changed(False)["commands"], [])
        self.phpshell.assert_not_called()
        with set_module_args(dict(powerd_ac_mode="adp", powerd_battery_mode="min", powerd_normal_mode="max")):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set powerd_ac_mode='adp', powerd_battery_mode='min', powerd_normal_mode='max'"])
        system = ET.parse(self.tmp_file).find("system")
        self.assertEqual(system.findtext("powerd_ac_mode"), "adp")
        self.assertEqual(system.findtext("powerd_battery_mode"), "min")
        self.assertEqual(system.findtext("powerd_normal_mode"), "max")
        self.assertIn("activate_powerd();", self.phpshell.call_args[0][0])
        with set_module_args(dict(powerd_enable=False)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set powerd_enable=False"])
        system = ET.parse(self.tmp_file).find("system")
        self.assertIsNone(system.find("powerd_enable"))
        self.assertEqual(system.findtext("powerd_ac_mode"), "adp")
        self.assertIn("activate_powerd();", self.phpshell.call_args[0][0])

    def test_setup_powerd_mode_invalid(self):
        """test setup powerd with a mode the web page does not offer"""
        self.load_fixtures()
        with set_module_args(dict(powerd_ac_mode="fast")):
            self.assertIn("powerd_ac_mode", self.failed()["msg"])
        self.assertFalse(self.load_xml_result())

    def test_setup_gw_down_kill_states(self):
        """test setup gw_down_kill_states: from none to down, again (no change), then all"""
        self.load_fixtures()
        tree = ET.parse(self.tmp_file)
        ET.SubElement(tree.find("system"), "gw_down_kill_states").text = "none"
        tree.write(self.tmp_file)
        with set_module_args(dict(gw_down_kill_states="down")):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set gw_down_kill_states='down'"])
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/gw_down_kill_states"), "down")
        cmd = self.phpshell.call_args[0][0]
        self.assertIn("filter_configure();", cmd)
        self.assertNotIn("activate_powerd();", cmd)
        self.assertNotIn("set_single_sysctl(", cmd)
        with set_module_args(dict(gw_down_kill_states="down")):
            self.assertEqual(self.changed(False)["commands"], [])
        with set_module_args(dict(gw_down_kill_states="all")):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set gw_down_kill_states='all'"])

    def test_setup_statepolicy(self):
        """test setup statepolicy: floating, again (no change), then back to if-bound"""
        self.load_fixtures()
        with set_module_args(dict(statepolicy="floating")):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set statepolicy='floating'"])
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/statepolicy"), "floating")
        cmd = self.phpshell.call_args[0][0]
        self.assertIn("filter_configure();", cmd)
        self.assertNotIn("activate_powerd();", cmd)
        with set_module_args(dict(statepolicy="floating")):
            self.assertEqual(self.changed(False)["commands"], [])
        with set_module_args(dict(statepolicy="if-bound")):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set statepolicy='if-bound'"])
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/statepolicy"), "if-bound")

    def test_setup_crypto_hardware_uses_target_module_list(self):
        self.load_fixtures()
        self.php.return_value = ["cryptodev"]
        with set_module_args({"crypto_hardware": "qat"}):
            self.assertEqual(self.failed()["msg"], "Please select a valid Cryptographic Accelerator.")
        self.assertFalse(self.load_xml_result())

        with set_module_args({"crypto_hardware": "cryptodev"}):
            self.changed(changed=True)
            self.changed(changed=False)
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/crypto_hardware"), "cryptodev")
        self.assertIn("getSystemAdvancedMiscCryptoModules()", self.php.call_args[0][0])

    def test_setup_crypto_hardware_can_be_cleared_without_querying_modules(self):
        self.load_fixtures()
        config = ET.parse(self.tmp_file)
        system = config.find("system")
        hardware = system.find("crypto_hardware")
        if hardware is None:
            hardware = ET.SubElement(system, "crypto_hardware")
        hardware.text = "aesni"
        config.write(self.tmp_file, encoding="utf-8")

        with set_module_args({"crypto_hardware": ""}):
            self.changed(changed=True)
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/crypto_hardware"), "")
        self.php.assert_not_called()

    def test_setup_crypto_hardware_legacy_fallback(self):
        self.load_fixtures()
        self.php.return_value = None
        with set_module_args({"crypto_hardware": "unknown"}):
            self.assertEqual(self.failed()["msg"], "Please select a valid Cryptographic Accelerator.")
        with set_module_args({"crypto_hardware": "qat"}):
            self.changed(changed=True)
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/crypto_hardware"), "qat")

    def test_setup_ipsec_mb(self):
        """test setup ipsec_mb: off (absent in the fixture), on, again (no change), then off"""
        self.load_fixtures()
        with set_module_args(dict(ipsec_mb=False)):
            self.assertEqual(self.changed(False)["commands"], [])
        self.phpshell.assert_not_called()
        with set_module_args(dict(ipsec_mb=True, _ansible_diff=True)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set ipsec_mb=True"])
        self.assertNotIn("ipsec_mb", result["diff"]["before"])
        self.assertEqual(result["diff"]["after"]["ipsec_mb"], "")
        ipsec_mb = ET.parse(self.tmp_file).find("system/ipsec_mb")
        self.assertIsNotNone(ipsec_mb)
        self.assertFalse(ipsec_mb.text)
        # What the Miscellaneous page runs for the crypto modules, and nothing more
        self.assertIn("load_crypto();", self.phpshell.call_args[0][0])
        for step in ("setup_loader_settings();", "prefer_ipv4_or_ipv6();", "activate_powerd();", "system_hostname_configure();"):
            self.assertNotIn(step, self.phpshell.call_args[0][0])
        self.phpshell.reset_mock()
        with set_module_args(dict(ipsec_mb=True)):
            self.assertEqual(self.changed(False)["commands"], [])
        self.phpshell.assert_not_called()
        with set_module_args(dict(ipsec_mb=False)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set ipsec_mb=False"])
        self.assertIsNone(ET.parse(self.tmp_file).find("system/ipsec_mb"))
        self.assertIn("load_crypto();", self.phpshell.call_args[0][0])

    def test_setup_ipsec_mb_omitted(self):
        """test that ipsec_mb set by pfSense is kept when omitted, then removed with false"""
        self.load_fixtures()
        tree = ET.parse(self.tmp_file)
        ET.SubElement(tree.find("system"), "ipsec_mb")
        tree.write(self.tmp_file)
        with set_module_args(dict(hostname="acme")):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set hostname='acme'"])
        self.assertIsNotNone(ET.parse(self.tmp_file).find("system/ipsec_mb"))
        with set_module_args(dict(ipsec_mb=True)):
            self.assertEqual(self.changed(False)["commands"], [])
        with set_module_args(dict(ipsec_mb=False)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set ipsec_mb=False"])
        self.assertIsNone(ET.parse(self.tmp_file).find("system/ipsec_mb"))
        self.assertIn("load_crypto();", self.phpshell.call_args[0][0])

    def test_setup_dns_addresses(self):
        """test setup dns"""
        setup = dict(dns_addresses="8.8.4.4 8.8.8.8", dns_hostnames="acme1 acme2", dns_gateways="none GW_WAN")
        command = "update setup general set dns_addresses='8.8.4.4 8.8.8.8', dns_hostnames='acme1 acme2', dns_gateways='none GW_WAN'"
        self.do_module_test(setup, command=command, state=None)

    def configure_dns_fixture(self, addresses=("8.8.4.4", "8.8.8.8"), first_gateway="none"):
        self.load_fixtures()
        config = ET.parse(self.tmp_file)
        system = config.find("system")
        for address in addresses:
            ET.SubElement(system, "dnsserver").text = address
        ET.SubElement(system, "dns1gw").text = first_gateway
        ET.SubElement(system, "dns2gw").text = "none"
        ET.SubElement(system, "dns2host").text = "resolver.example.com"
        config.write(self.tmp_file, encoding="utf-8")

    def test_setup_omitted_dns_options_preserve_xml(self):
        self.configure_dns_fixture()
        with set_module_args({}):
            self.changed(changed=False)
        self.assertFalse(self.load_xml_result())
        with set_module_args({"hostname": "updated"}):
            result = self.changed(changed=True)
        self.assertEqual(result["commands"], ["update setup general set hostname='updated'"])
        for key in ("dnsserver", "dns1gw", "dns2gw", "dns2host"):
            self.assertEqual(result["diff"]["after"][key], result["diff"]["before"][key])
        self.run_command.assert_not_called()
        self.php.assert_not_called()

    def test_setup_dns_addresses_preserve_omitted_slot_settings(self):
        self.configure_dns_fixture()
        with set_module_args({"dns_addresses": "1.1.1.1"}):
            result = self.changed(changed=True)
        after = result["diff"]["after"]
        self.assertEqual(after["dnsserver"], "1.1.1.1")
        self.assertEqual(after["dns1gw"], "none")
        self.assertEqual(after["dns2gw"], "none")
        self.assertEqual(after["dns2host"], "resolver.example.com")
        self.assertEqual(result["commands"], ["update setup general set dns_addresses='1.1.1.1'"])
        self.run_command.assert_not_called()

    def test_setup_dns_hostnames_only(self):
        self.configure_dns_fixture()
        with set_module_args({"dns_hostnames": "updated.example.com none"}):
            result = self.changed(changed=True)
        after = result["diff"]["after"]
        self.assertEqual(after["dnsserver"], ["8.8.4.4", "8.8.8.8"])
        self.assertEqual(after["dns1gw"], "none")
        self.assertEqual(after["dns2gw"], "none")
        self.assertEqual(after["dns1host"], "updated.example.com")
        self.assertNotIn("dns2host", after)
        self.assertEqual(result["commands"], ["update setup general set dns_hostnames='updated.example.com'"])
        self.run_command.assert_not_called()
        # A General Setup option: the General Setup steps restart the DNS Resolver, which reads the hostnames for DNS over TLS
        for step in self.GENERAL_SETUP_STEPS + ("services_unbound_configure();",):
            self.assertIn(step, self.phpshell.call_args[0][0])

    def test_setup_dns_gateway_only(self):
        self.configure_dns_fixture(addresses=("8.8.4.4",))
        with set_module_args({"dns_gateways": "GW_WAN"}):
            result = self.changed(changed=True)
            self.changed(changed=False)
        after = result["diff"]["after"]
        self.assertEqual(after["dnsserver"], "8.8.4.4")
        self.assertEqual(after["dns1gw"], "GW_WAN")
        self.assertNotIn("dns2gw", after)
        self.assertEqual(after["dns2host"], "resolver.example.com")
        self.assertEqual(result["commands"], ["update setup general set dns_gateways='GW_WAN'"])
        self.run_command.assert_called_once_with("/sbin/route delete 8.8.4.4")
        # A General Setup option: the General Setup steps add the route of the new gateway (system_resolvconf_generate())
        for step in self.GENERAL_SETUP_STEPS:
            self.assertIn(step, self.phpshell.call_args[0][0])

    def test_setup_dns_addresses_invalid(self):
        """test setup dns"""
        setup = dict(dns_addresses="8.8.4.4 8.8.8.8 256.255.254.253", dns_hostnames="acme1 acme2", dns_gateways="none GW_WAN")
        msg = "A valid IP address must be specified for DNS server 256.255.254.253."
        self.do_module_test(setup, msg=msg, state=None, failed=True)

    def test_setup_dns_addresses_ipv6(self):
        """test setup dns"""
        setup = dict(dns_addresses="2001::8 8.8.4.4", dns_hostnames="acme1 acme2", dns_gateways="none GW_WAN")
        command = "update setup general set dns_addresses='2001::8 8.8.4.4', dns_hostnames='acme1 acme2', dns_gateways='none GW_WAN'"
        self.do_module_test(setup, command=command, state=None)

    def test_setup_dns_addresses_invalid_ipv4(self):
        """test setup dns"""
        setup = dict(dns_addresses="8.8.4.4 8.8.8.8", dns_hostnames="acme1 acme2", dns_gateways="none GW_LAN6")
        msg = 'The IPv6 gateway "GW_LAN6" can not be specified for IPv4 DNS server "8.8.8.8".'
        self.do_module_test(setup, msg=msg, state=None, failed=True)

    def test_setup_dns_addresses_invalid_ipv6(self):
        """test setup dns"""
        setup = dict(dns_addresses="8.8.4.4 2001::8", dns_hostnames="acme1 acme2", dns_gateways="none GW_WAN")
        msg = 'The IPv4 gateway "GW_WAN" can not be specified for IPv6 DNS server "2001::8".'
        self.do_module_test(setup, msg=msg, state=None, failed=True)

    def test_setup_dns_addresses_invalid_gw(self):
        """test setup dns"""
        setup = dict(dns_addresses="8.8.4.4 8.8.8.8", dns_hostnames="acme1 acme2", dns_gateways="none GW_ACME")
        msg = 'The gateway "GW_ACME" does not exist.'
        self.do_module_test(setup, msg=msg, state=None, failed=True)

    def test_setup_dns_addresses_invalid_gw2(self):
        """test setup dns"""
        setup = dict(dns_addresses="8.8.4.4 192.168.1.1", dns_hostnames="acme1 acme2", dns_gateways="none GW_WAN")
        msg = "A gateway can not be assigned to DNS '192.168.1.1' server which is on a directly connected network."
        self.do_module_test(setup, msg=msg, state=None, failed=True)

    def test_setup_dns_gateway_rejects_networks_returned_by_pfsense(self):
        self.php.return_value = "198.51.100.0/24 203.0.113.32/27 2001:db8:10::/64"
        for address, gateway in (("198.51.100.10", "GW_WAN"), ("203.0.113.33", "GW_WAN"), ("2001:db8:10::1", "GW_LAN6")):
            with self.subTest(address=address):
                self.do_module_test(
                    dict(dns_addresses=address, dns_gateways=gateway),
                    msg=f"A gateway can not be assigned to DNS '{address}' server which is on a directly connected network.",
                    state=None,
                    failed=True,
                )
        self.assertEqual(self.php.call_count, 3)
        self.assertIn("filter_get_direct_networks_list()", self.php.call_args[0][0])

    def test_setup_dns_address_with_retained_gateway_is_validated(self):
        self.configure_dns_fixture(addresses=("8.8.4.4",), first_gateway="GW_WAN")
        with set_module_args({"dns_addresses": "192.168.1.1"}):
            self.assertIn("directly connected network", self.failed()["msg"])
        self.assertFalse(self.load_xml_result())

    def test_setup_dns_gateway_uses_one_live_network_lookup(self):
        self.php.return_value = ""
        self.load_fixtures()
        with set_module_args({"dns_addresses": "192.168.1.1 8.8.8.8", "dns_gateways": "GW_WAN GW_WAN", "_ansible_check_mode": True}):
            self.changed(changed=True)
        self.php.assert_called_once()
        self.assertFalse(self.load_xml_result())

    def test_setup_dns_addresses_duplicates(self):
        """test setup dns"""
        setup = dict(dns_addresses="8.8.8.8 8.8.8.8", dns_hostnames="acme1 acme2", dns_gateways="none GW_WAN")
        msg = "Each configured DNS server must have a unique IP address. Remove the duplicated IP."
        self.do_module_test(setup, msg=msg, state=None, failed=True)

    def test_setup_althostnames(self):
        """test setup althostnames: set, again (no change), then removed by an empty list"""
        self.load_fixtures()
        names = ["fw.example.com", "192.168.1.1", "2001:db8::1"]
        with set_module_args(dict(althostnames=names)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set althostnames='fw.example.com 192.168.1.1 2001:db8::1'"])
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/webgui/althostnames"), "fw.example.com 192.168.1.1 2001:db8::1")
        self.assertNotIn("prefer_ipv4_or_ipv6();", self.phpshell.call_args[0][0])
        with set_module_args(dict(althostnames=names)):
            self.assertEqual(self.changed(False)["commands"], [])
        with set_module_args(dict(althostnames=[])):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set althostnames=none"])
        webgui = ET.parse(self.tmp_file).find("system/webgui")
        self.assertIsNone(webgui.find("althostnames"))
        self.assertEqual(webgui.findtext("protocol"), "http")
        with set_module_args(dict(althostnames=[])):
            self.assertEqual(self.changed(False)["commands"], [])

    def test_setup_althostnames_invalid(self):
        """test setup althostnames with a name that is not a hostname"""
        self.load_fixtures()
        with set_module_args(dict(althostnames=["fw.example.com", "fw example"])):
            self.assertIn("alternate hostname fw example", self.failed()["msg"])

    def test_setup_webguiport(self):
        """test setup webguiport: set, again (no change), changed, then back to the default with 0"""
        self.load_fixtures()
        with set_module_args(dict(webguiport=8443, _ansible_diff=True)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set webguiport='8443'"])
        self.assertNotIn("port", result["diff"]["before"]["webgui"])
        self.assertEqual(result["diff"]["after"]["webgui"]["port"], "8443")
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/webgui/port"), "8443")
        # What the page does on save: the filter reload moves the anti-lockout rule, and the webConfigurator restarts
        self.assertIn("filter_configure();", self.phpshell.call_args[0][0])
        self.assertIn("restart_GUI();", self.phpshell.call_args[0][0])
        self.phpshell.reset_mock()
        with set_module_args(dict(webguiport=8443)):
            self.assertEqual(self.changed(False)["commands"], [])
        self.phpshell.assert_not_called()
        with set_module_args(dict(webguiport=65535)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set webguiport='65535'"])
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/webgui/port"), "65535")
        self.assertIn("restart_GUI();", self.phpshell.call_args[0][0])
        with set_module_args(dict(webguiport=0)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set webguiport=none"])
        webgui = ET.parse(self.tmp_file).find("system/webgui")
        self.assertIsNone(webgui.find("port"))
        self.assertEqual(webgui.findtext("protocol"), "http")
        self.assertEqual(webgui.findtext("ssl-certref"), "5c00e5f9029df")
        self.assertIn("restart_GUI();", self.phpshell.call_args[0][0])
        self.phpshell.reset_mock()
        with set_module_args(dict(webguiport=0)):
            self.assertEqual(self.changed(False)["commands"], [])
        self.phpshell.assert_not_called()

    def test_setup_webguiport_restart_only_on_change(self):
        """test that the webConfigurator restarts for a port change, not for another setting, and that an omitted port is kept"""
        self.load_fixtures()
        with set_module_args(dict(hostname="acme", webguifixedmenu=True)):
            self.changed(True)
        self.assertNotIn("restart_GUI();", self.phpshell.call_args[0][0])
        with set_module_args(dict(hostname="acme2", webguiport=8443)):
            self.changed(True)
        self.assertIn("restart_GUI();", self.phpshell.call_args[0][0])
        with set_module_args(dict(hostname="acme3", webguiport=8443)):
            self.changed(True)
        self.assertNotIn("restart_GUI();", self.phpshell.call_args[0][0])
        with set_module_args(dict(hostname="acme4")):
            self.changed(True)
        self.assertNotIn("restart_GUI();", self.phpshell.call_args[0][0])
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/webgui/port"), "8443")

    def test_setup_webguiport_empty(self):
        """test that 0 removes an empty port element without a restart, as pfSense reads it as the default port"""
        self.load_fixtures()
        tree = ET.parse(self.tmp_file)
        ET.SubElement(tree.find("system/webgui"), "port")
        tree.write(self.tmp_file)
        with set_module_args(dict(webguiport=0)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set webguiport=none"])
        self.assertIsNone(ET.parse(self.tmp_file).find("system/webgui/port"))
        self.assertNotIn("restart_GUI();", self.phpshell.call_args[0][0])
        with set_module_args(dict(webguiport=0)):
            self.assertEqual(self.changed(False)["commands"], [])

    def test_setup_webguiport_invalid(self):
        """test setup webguiport values the web form does not accept"""
        self.load_fixtures()
        for value in (-1, 65536):
            with set_module_args(dict(webguiport=value)):
                self.assertEqual(self.failed()["msg"], "webguiport must be 0 (pfSense's default port) or a port number from 1 to 65535.")
        with set_module_args(dict(webguiport="https")):
            self.assertIn("cannot be converted to an int", self.failed()["msg"])
        self.assertFalse(self.load_xml_result())

    def test_setup_ipv6allow(self):
        """test setup ipv6allow: off (the fixture has it on), again (no change), then on"""
        self.load_fixtures()
        with set_module_args(dict(ipv6allow=False)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set ipv6allow=False"])
        self.assertIsNone(ET.parse(self.tmp_file).find("system/ipv6allow"))
        self.assertIn("prefer_ipv4_or_ipv6();", self.phpshell.call_args[0][0])
        self.assertIn("filter_configure();", self.phpshell.call_args[0][0])
        with set_module_args(dict(ipv6allow=False)):
            self.assertEqual(self.changed(False)["commands"], [])
        with set_module_args(dict(ipv6allow=True)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set ipv6allow=True"])
        self.assertIsNotNone(ET.parse(self.tmp_file).find("system/ipv6allow"))

    def assert_empty_field(self, param):
        """check that the system field is there and empty, as the web GUI saves an empty input"""
        elt = ET.parse(self.tmp_file).find("system/" + param)
        self.assertIsNotNone(elt)
        self.assertFalse(elt.text)

    def test_setup_maximumstates(self):
        """test setup maximumstates: set, again (no change), then back to the default with 0"""
        self.load_fixtures()
        with set_module_args(dict(maximumstates=406000)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set maximumstates='406000'"])
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/maximumstates"), "406000")
        self.assertIn("setup_loader_settings();", self.phpshell.call_args[0][0])
        self.assertNotIn("prefer_ipv4_or_ipv6();", self.phpshell.call_args[0][0])
        with set_module_args(dict(maximumstates=406000)):
            self.assertEqual(self.changed(False)["commands"], [])
        with set_module_args(dict(maximumstates=0)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set maximumstates=''"])
        self.assert_empty_field("maximumstates")
        self.assertIn("setup_loader_settings();", self.phpshell.call_args[0][0])
        with set_module_args(dict(maximumstates=0)):
            self.assertEqual(self.changed(False)["commands"], [])

    def test_setup_maximumstates_invalid(self):
        """test setup maximumstates below 0"""
        self.load_fixtures()
        with set_module_args(dict(maximumstates=-1)):
            self.assertEqual(self.failed()["msg"], "The Firewall Maximum States value must be 0 or more.")

    FILTERDNS_KILL = "killbypid(g_get('varrun_path') . '/filterdns.pid');"

    def test_setup_maximumfrags(self):
        """test setup maximumfrags: set, again (no change), then back to the default with 0"""
        self.load_fixtures()
        with set_module_args(dict(maximumfrags=10000)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set maximumfrags='10000'"])
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/maximumfrags"), "10000")
        cmd = self.phpshell.call_args[0][0]
        self.assertIn("filter_configure();", cmd)
        self.assertNotIn(self.FILTERDNS_KILL, cmd)
        self.assertNotIn("setup_loader_settings();", cmd)
        self.phpshell.reset_mock()
        with set_module_args(dict(maximumfrags=10000)):
            self.assertEqual(self.changed(False)["commands"], [])
        self.phpshell.assert_not_called()
        with set_module_args(dict(maximumfrags=0)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set maximumfrags=''"])
        self.assert_empty_field("maximumfrags")
        self.assertIn("filter_configure();", self.phpshell.call_args[0][0])
        with set_module_args(dict(maximumfrags=0)):
            self.assertEqual(self.changed(False)["commands"], [])

    def test_setup_aliasesresolveinterval(self):
        """test setup aliasesresolveinterval: set, again (no change), then back to the default with 0"""
        self.load_fixtures()
        with set_module_args(dict(aliasesresolveinterval=600)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set aliasesresolveinterval='600'"])
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/aliasesresolveinterval"), "600")
        cmd = self.phpshell.call_args[0][0]
        # As the page does, filterdns is killed before the filter reload, which restarts it with the new interval
        self.assertIn("if (isvalidpid(g_get('varrun_path') . '/filterdns.pid')) {", cmd)
        self.assertLess(cmd.index(self.FILTERDNS_KILL), cmd.index("filter_configure();"))
        self.assertNotIn("setup_loader_settings();", cmd)
        self.phpshell.reset_mock()
        with set_module_args(dict(aliasesresolveinterval=600)):
            self.assertEqual(self.changed(False)["commands"], [])
        self.phpshell.assert_not_called()
        with set_module_args(dict(aliasesresolveinterval=0)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set aliasesresolveinterval=''"])
        self.assert_empty_field("aliasesresolveinterval")
        self.assertIn(self.FILTERDNS_KILL, self.phpshell.call_args[0][0])
        with set_module_args(dict(aliasesresolveinterval=0)):
            self.assertEqual(self.changed(False)["commands"], [])

    def test_setup_reflectiontimeout(self):
        """test setup reflectiontimeout: set, again (no change), then back to the default with 0"""
        self.load_fixtures()
        with set_module_args(dict(reflectiontimeout=30)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set reflectiontimeout='30'"])
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/reflectiontimeout"), "30")
        cmd = self.phpshell.call_args[0][0]
        self.assertIn("filter_configure();", cmd)
        self.assertNotIn(self.FILTERDNS_KILL, cmd)
        self.assertNotIn("setup_loader_settings();", cmd)
        self.phpshell.reset_mock()
        with set_module_args(dict(reflectiontimeout=30)):
            self.assertEqual(self.changed(False)["commands"], [])
        self.phpshell.assert_not_called()
        with set_module_args(dict(reflectiontimeout=0)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set reflectiontimeout=''"])
        self.assert_empty_field("reflectiontimeout")
        self.assertIn("filter_configure();", self.phpshell.call_args[0][0])
        with set_module_args(dict(reflectiontimeout=0)):
            self.assertEqual(self.changed(False)["commands"], [])

    ZERO_DEFAULTS = dict(
        maximumstates=0,
        maximumfrags=0,
        aliasesresolveinterval=0,
        reflectiontimeout=0,
        sshguard_threshold=0,
        sshguard_blocktime=0,
        sshguard_detection_time=0,
    )

    def assert_no_default_apply_steps(self):
        """check that the apply ran none of the steps for the values that take 0 for pfSense's default"""
        cmd = self.phpshell.call_args[0][0]
        for step in ("setup_loader_settings();", self.FILTERDNS_KILL, "system_sshguard_stop();"):
            self.assertNotIn(step, cmd)

    def test_setup_zero_default_missing(self):
        """test that 0 leaves a missing field missing, which pfSense reads as an empty one: no change, no apply step"""
        self.load_fixtures()
        with set_module_args(dict(self.ZERO_DEFAULTS)):
            self.assertEqual(self.changed(False)["commands"], [])
        self.phpshell.assert_not_called()
        self.assertFalse(self.load_xml_result())
        with set_module_args(dict(self.ZERO_DEFAULTS, hostname="acme")):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set hostname='acme'"])
        system = ET.parse(self.tmp_file).find("system")
        for param in self.ZERO_DEFAULTS:
            self.assertIsNone(system.find(param))
        self.assert_no_default_apply_steps()

    def test_setup_zero_default_empty(self):
        """test that 0 leaves the empty fields the web GUI saves empty: no change, no apply step"""
        self.load_fixtures()
        tree = ET.parse(self.tmp_file)
        for param in self.ZERO_DEFAULTS:
            ET.SubElement(tree.find("system"), param)
        tree.write(self.tmp_file)
        with set_module_args(dict(self.ZERO_DEFAULTS)):
            self.assertEqual(self.changed(False)["commands"], [])
        self.phpshell.assert_not_called()
        self.assertFalse(self.load_xml_result())
        with set_module_args(dict(self.ZERO_DEFAULTS, hostname="acme")):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set hostname='acme'"])
        for param in self.ZERO_DEFAULTS:
            self.assert_empty_field(param)
        self.assert_no_default_apply_steps()

    def test_setup_firewall_values_invalid(self):
        """test setup firewall values below 0"""
        self.load_fixtures()
        for param, label in (
            ("maximumfrags", "Firewall Maximum Fragment Entries"),
            ("aliasesresolveinterval", "Aliases Hostnames Resolve Interval"),
            ("reflectiontimeout", "Reflection Timeout"),
        ):
            with set_module_args({param: -1}):
                self.assertEqual(self.failed()["msg"], "The {0} value must be 0 or more.".format(label))
        self.assertFalse(self.load_xml_result())

    def test_setup_sshguard(self):
        """test setup login protection: set, again (no change), then back to the defaults with 0"""
        self.load_fixtures()
        args = dict(sshguard_threshold=30, sshguard_blocktime=120, sshguard_detection_time=1800)
        with set_module_args(args):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set sshguard_threshold='30', sshguard_blocktime='120', sshguard_detection_time='1800'"])
        system = ET.parse(self.tmp_file).find("system")
        self.assertEqual(system.findtext("sshguard_threshold"), "30")
        self.assertEqual(system.findtext("sshguard_blocktime"), "120")
        self.assertEqual(system.findtext("sshguard_detection_time"), "1800")
        self.assertIn("system_sshguard_stop();$retval |= system_syslogd_start(true);", self.phpshell.call_args[0][0])
        self.phpshell.reset_mock()
        with set_module_args(args):
            self.assertEqual(self.changed(False)["commands"], [])
        self.phpshell.assert_not_called()
        with set_module_args(dict(sshguard_blocktime=0)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set sshguard_blocktime=''"])
        self.assert_empty_field("sshguard_blocktime")
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/sshguard_threshold"), "30")
        self.assertIn("system_sshguard_stop();", self.phpshell.call_args[0][0])
        with set_module_args(dict(sshguard_blocktime=0)):
            self.assertEqual(self.changed(False)["commands"], [])

    def test_setup_sshguard_whitelist(self):
        """test setup sshguard_whitelist: set, again (no change), then changed"""
        self.load_fixtures()
        with set_module_args(dict(sshguard_whitelist=["10.0.0.0/8", "2001:db8::/32"])):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set sshguard_whitelist='10.0.0.0/8 2001:db8::/32'"])
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/sshguard_whitelist"), "10.0.0.0/8 2001:db8::/32")
        self.assertIn("system_sshguard_stop();$retval |= system_syslogd_start(true);", self.phpshell.call_args[0][0])
        self.phpshell.reset_mock()
        with set_module_args(dict(sshguard_whitelist=["10.0.0.0/8", "2001:db8::/32"])):
            self.assertEqual(self.changed(False)["commands"], [])
        self.phpshell.assert_not_called()
        with set_module_args(dict(sshguard_whitelist=["192.168.1.0/24"], sshguard_threshold=40)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set sshguard_threshold='40', sshguard_whitelist='192.168.1.0/24'"])
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/sshguard_whitelist"), "192.168.1.0/24")

    def test_setup_sshguard_whitelist_empty(self):
        """test that an empty sshguard_whitelist leaves a missing list missing, and clears a stored one to an empty field"""
        self.load_fixtures()
        with set_module_args(dict(sshguard_whitelist=[])):
            self.assertEqual(self.changed(False)["commands"], [])
        self.phpshell.assert_not_called()
        self.assertFalse(self.load_xml_result())
        self.assertIsNone(ET.parse(self.tmp_file).find("system/sshguard_whitelist"))
        with set_module_args(dict(sshguard_whitelist=["10.0.0.0/8"])):
            self.changed(True)
        with set_module_args(dict(sshguard_whitelist=[])):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set sshguard_whitelist=''"])
        self.assert_empty_field("sshguard_whitelist")
        self.assertIn("system_sshguard_stop();$retval |= system_syslogd_start(true);", self.phpshell.call_args[0][0])
        self.phpshell.reset_mock()
        with set_module_args(dict(sshguard_whitelist=[])):
            self.assertEqual(self.changed(False)["commands"], [])
        self.phpshell.assert_not_called()

    def test_setup_sshguard_restart_only_on_change(self):
        """test that sshguard is restarted for a pass list change, not for another setting"""
        self.load_fixtures()
        with set_module_args(dict(hostname="acme")):
            self.changed(True)
        self.assertNotIn("system_sshguard_stop();", self.phpshell.call_args[0][0])
        with set_module_args(dict(sshguard_whitelist=["10.0.0.0/8"])):
            self.changed(True)
        self.assertIn("system_sshguard_stop();", self.phpshell.call_args[0][0])

    def test_setup_sshguard_invalid(self):
        """test setup login protection values the web form does not accept"""
        self.load_fixtures()
        for param, value in (("sshguard_threshold", 5), ("sshguard_blocktime", 125), ("sshguard_detection_time", -10)):
            with set_module_args({param: value}):
                self.assertEqual(self.failed()["msg"], "{0} must be 0 (pfSense's default) or a multiple of 10, 10 or more.".format(param))
        self.assertFalse(self.load_xml_result())

    def test_setup_diff_keeps_managed_fields(self):
        """test that the diff does not show the users and their password hashes"""
        self.load_fixtures()
        tree = ET.parse(self.tmp_file)
        ET.SubElement(tree.find("system/webgui"), "backend").text = "pfsense"
        tree.write(self.tmp_file)
        password_hash = ET.parse(self.tmp_file).findtext("system/user/bcrypt-hash")
        self.assertTrue(password_hash)
        with set_module_args(dict(hostname="acme", webguifixedmenu=True, dns_addresses="8.8.8.8", _ansible_diff=True)):
            result = self.changed(True)
        self.assertNotIn(password_hash, repr(result))
        for side in ("before", "after"):
            self.assertNotIn("user", result["diff"][side])
            self.assertNotIn("backend", result["diff"][side]["webgui"])
            # A field the module manages, with webguiproto
            self.assertEqual(result["diff"][side]["webgui"]["protocol"], "http")
        self.assertEqual(result["diff"]["after"]["hostname"], "acme")
        self.assertEqual(result["diff"]["after"]["webgui"]["webguifixedmenu"], "fixed")
        self.assertEqual(result["diff"]["after"]["dnsserver"], "8.8.8.8")
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/user/bcrypt-hash"), password_hash)

    GENERAL_SETUP_STEPS = (
        "system_hostname_configure();",
        "system_hosts_generate();",
        "system_resolvconf_generate();",
        "system_timezone_configure();",
        "system_ntp_configure();",
    )

    # The apply steps, by name, with the code that shows each one. The DNS server restart is counted apart, since
    # the General Setup steps restart it too.
    APPLY_STEPS = dict(
        general="system_hostname_configure();",
        dns_reload='send_event("service reload dns");',
        pam="set_pam_auth();",
        prefer_ip="prefer_ipv4_or_ipv6();",
        loader="setup_loader_settings();",
        filterdns="killbypid(g_get('varrun_path') . '/filterdns.pid');",
        filter="filter_configure();",
        sshguard="system_sshguard_stop();",
        console="console_configure();",
        bell="set_single_sysctl('kern.vt.enable_bell',",
        powerd="activate_powerd();",
        crypto="load_crypto();",
        thermal="load_thermal_hardware();",
        sshd="restart_SSHD();",
        webgui="restart_GUI();",
    )

    def apply_steps(self, params):
        """return the names of the apply steps the module runs for params, on the fixture"""
        self.load_fixtures()
        self.phpshell.reset_mock()
        with set_module_args(dict(params)):
            self.changed(True)
        cmd = self.phpshell.call_args[0][0]
        steps = set(name for name, code in self.APPLY_STEPS.items() if code in cmd)
        general = "general" in steps
        for code in self.GENERAL_SETUP_STEPS:
            self.assertEqual(code in cmd, general, code)
        restarts = cmd.count("services_unbound_configure();")
        self.assertLessEqual(restarts, 1, cmd)
        if restarts and not general:
            steps.add("dns_restart")
        return steps

    def test_setup_apply_steps(self):
        """test that a change runs what its page runs on save: the General Setup steps only for a General Setup option"""
        cases = (
            # System > General Setup
            (dict(hostname="acme"), {"general", "filter"}),
            (dict(timeservers="pool.ntp.org"), {"general", "filter"}),
            (dict(dns_addresses="8.8.8.8"), {"general", "filter"}),
            (dict(webguicss="pfSense-dark"), {"general", "filter"}),
            (dict(dnsallowoverride=False), {"general", "dns_reload", "filter"}),
            # System > User Manager > Settings
            (dict(authmode="Local Database"), {"pam"}),
            (dict(shellauth=True), {"pam"}),
            # System > Advanced > Admin Access
            (dict(webguiport=8443), {"filter", "webgui"}),
            (dict(althostnames=["fw.example.com"]), {"filter"}),
            (dict(nohttpreferercheck=True), {"filter"}),
            (dict(nodnsrebindcheck=True), {"filter", "dns_restart"}),
            (dict(sshguard_threshold=40), {"filter", "sshguard"}),
            (dict(sshguard_whitelist=["10.0.0.0/8"]), {"filter", "sshguard"}),
            (dict(webguiproto="https"), {"filter", "webgui"}),
            (dict(max_procs=4), {"filter", "webgui"}),
            (dict(disablehttpredirect=True), {"filter", "webgui"}),
            (dict(disablehsts=True), {"filter", "webgui"}),
            (dict(ocsp_staple=True), {"filter", "webgui"}),
            (dict(loginautocomplete=False), {"filter"}),
            (dict(quietlogin=True), {"filter"}),
            (dict(roaming=False), {"filter"}),
            (dict(noantilockout=True), {"filter"}),
            (dict(pagenamefirst=True), {"filter"}),
            (dict(enableserial=True), {"filter", "console"}),
            (dict(serialspeed=9600), {"filter", "console"}),
            (dict(primaryconsole="video"), {"filter", "console"}),
            (dict(disableconsolemenu=True), {"filter", "console"}),
            (dict(ssh_enable=False), {"filter", "sshd"}),
            (dict(ssh_port=2222), {"filter", "sshd"}),
            (dict(ssh_auth="key_only"), {"filter", "sshd"}),
            (dict(ssh_agentforwarding=True), {"filter", "sshd"}),
            # System > Advanced > Firewall & NAT
            (dict(statepolicy="floating"), {"filter"}),
            (dict(maximumstates=406000), {"loader", "filter"}),
            (dict(maximumfrags=10000), {"filter"}),
            (dict(aliasesresolveinterval=600), {"filterdns", "filter"}),
            (dict(reflectiontimeout=30), {"filter"}),
            # System > Advanced > Networking
            (dict(ipv6allow=False), {"prefer_ip", "filter"}),
            # System > Advanced > Miscellaneous
            (dict(powerd_enable=True), {"powerd", "filter"}),
            (dict(powerd_ac_mode="max"), {"powerd", "filter"}),
            (dict(gw_down_kill_states="all"), {"filter"}),
            (dict(crypto_hardware="aesni"), {"crypto", "filter"}),
            (dict(ipsec_mb=True), {"crypto", "filter"}),
            (dict(thermal_hardware="coretemp"), {"thermal", "filter"}),
            # System > Advanced > Notifications
            (dict(consolebell=False), {"bell"}),
            # Several pages at once: each step runs once
            (dict(hostname="acme", nodnsrebindcheck=True, sshguard_threshold=40, consolebell=False), {"general", "filter", "sshguard", "bell"}),
            (dict(shellauth=True, consolebell=False), {"pam", "bell"}),
            (dict(webguiproto="https", max_procs=4, enableserial=True, disableconsolemenu=True), {"filter", "webgui", "console"}),
            (dict(pwhash="sha512", auth_refresh_time=60, consolebell=False), {"bell"}),
            (dict(pwhash="sha512", shellauth=True), {"pam"}),
            (dict(ssh_port=2222, ssh_auth="key_only", webguiport=8443, sshguard_threshold=40), {"filter", "sshguard", "sshd", "webgui"}),
        )
        networks = self.php.return_value
        for params, steps in cases:
            with self.subTest(params=params):
                # crypto_hardware is checked against the modules the target offers
                self.php.return_value = ["aesni"] if "crypto_hardware" in params else networks
                self.assertEqual(self.apply_steps(params), steps)

    def test_setup_apply_nothing(self):
        """test that a session timeout is saved with nothing to apply: the web GUI reads it on each request"""
        self.load_fixtures()
        with set_module_args(dict(session_timeout=60)):
            self.changed(True)
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/webgui/session_timeout"), "60")
        self.phpshell.assert_not_called()

    def test_setup_webguiproto(self):
        """test setup webguiproto: https, again (no change), then back to http"""
        self.load_fixtures()
        with set_module_args(dict(webguiproto="https", _ansible_diff=True)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set webguiproto='https'"])
        self.assertEqual(result["diff"]["before"]["webgui"]["protocol"], "http")
        self.assertEqual(result["diff"]["after"]["webgui"]["protocol"], "https")
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/webgui/protocol"), "https")
        # As the page does: the filter reload moves the anti-lockout rule to the default port of the new protocol, and
        # the webConfigurator restarts once
        cmd = self.phpshell.call_args[0][0]
        self.assertLess(cmd.index("filter_configure();"), cmd.index("restart_GUI();"))
        self.assertEqual(cmd.count("restart_GUI();"), 1)
        self.phpshell.reset_mock()
        with set_module_args(dict(webguiproto="https")):
            self.assertEqual(self.changed(False)["commands"], [])
        self.phpshell.assert_not_called()
        with set_module_args(dict(webguiproto="http")):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set webguiproto='http'"])
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/webgui/protocol"), "http")
        self.assertIn("restart_GUI();", self.phpshell.call_args[0][0])

    def test_setup_max_procs(self):
        """test setup max_procs: set, again (no change), the highest value, then values the page refuses"""
        self.load_fixtures()
        with set_module_args(dict(max_procs=4)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set max_procs='4'"])
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/webgui/max_procs"), "4")
        self.assertIn("restart_GUI();", self.phpshell.call_args[0][0])
        self.phpshell.reset_mock()
        with set_module_args(dict(max_procs=4)):
            self.assertEqual(self.changed(False)["commands"], [])
        self.phpshell.assert_not_called()
        with set_module_args(dict(max_procs=500)):
            self.changed(True)
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/webgui/max_procs"), "500")
        for value in (0, 501, -1):
            with set_module_args(dict(max_procs=value)):
                self.assertEqual(self.failed()["msg"], "max_procs must be a number from 1 to 500.")
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/webgui/max_procs"), "500")

    def test_setup_webguiproto_invalid(self):
        """test setup webguiproto with a protocol the page does not offer"""
        self.load_fixtures()
        with set_module_args(dict(webguiproto="ftp")):
            self.assertIn("webguiproto", self.failed()["msg"])
        self.assertFalse(self.load_xml_result())

    # The Admin Access options stored by presence, with their field
    ADMIN_ACCESS_FLAGS = dict(
        disablehttpredirect="disablehttpredirect",
        disablehsts="disablehsts",
        ocsp_staple="ocsp-staple",
        quietlogin="quietlogin",
        noantilockout="noantilockout",
        pagenamefirst="pagenamefirst",
    )

    def test_setup_admin_access_flags(self):
        """test the Admin Access flags: off (absent in the fixture), on (an empty field, as the page stores true), again (no change), then off"""
        for param, field in self.ADMIN_ACCESS_FLAGS.items():
            with self.subTest(param=param):
                self.load_fixtures()
                with set_module_args({param: False}):
                    self.assertEqual(self.changed(False)["commands"], [])
                with set_module_args({param: True, "_ansible_diff": True}):
                    result = self.changed(True)
                self.assertEqual(result["commands"], ["update setup general set {0}=True".format(param)])
                self.assertNotIn(field, result["diff"]["before"]["webgui"])
                self.assertEqual(result["diff"]["after"]["webgui"][field], "")
                elt = ET.parse(self.tmp_file).find("system/webgui/" + field)
                self.assertIsNotNone(elt)
                self.assertFalse(elt.text)
                with set_module_args({param: True}):
                    self.assertEqual(self.changed(False)["commands"], [])
                with set_module_args({param: False}):
                    result = self.changed(True)
                self.assertEqual(result["commands"], ["update setup general set {0}=False".format(param)])
                webgui = ET.parse(self.tmp_file).find("system/webgui")
                self.assertIsNone(webgui.find(field))
                self.assertEqual(webgui.findtext("protocol"), "http")

    def test_setup_loginautocomplete(self):
        """test setup loginautocomplete: on (set in the fixture, no change), off, then on again"""
        self.load_fixtures()
        with set_module_args(dict(loginautocomplete=True)):
            self.assertEqual(self.changed(False)["commands"], [])
        with set_module_args(dict(loginautocomplete=False)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set loginautocomplete=False"])
        self.assertIsNone(ET.parse(self.tmp_file).find("system/webgui/loginautocomplete"))
        cmd = self.phpshell.call_args[0][0]
        self.assertIn("filter_configure();", cmd)
        self.assertNotIn("restart_GUI();", cmd)
        with set_module_args(dict(loginautocomplete=False)):
            self.assertEqual(self.changed(False)["commands"], [])
        with set_module_args(dict(loginautocomplete=True)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set loginautocomplete=True"])
        self.assertIsNotNone(ET.parse(self.tmp_file).find("system/webgui/loginautocomplete"))

    def test_setup_roaming(self):
        """test setup roaming, stored as enabled or disabled as the page stores it: off, again (no change), then on"""
        self.load_fixtures()
        with set_module_args(dict(roaming=False, _ansible_diff=True)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set roaming='disabled'"])
        self.assertEqual(result["diff"]["after"]["webgui"]["roaming"], "disabled")
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/webgui/roaming"), "disabled")
        self.assertNotIn("restart_GUI();", self.phpshell.call_args[0][0])
        with set_module_args(dict(roaming=False)):
            self.assertEqual(self.changed(False)["commands"], [])
        with set_module_args(dict(roaming=True)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set roaming='enabled'"])
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/webgui/roaming"), "enabled")
        with set_module_args(dict(roaming=True)):
            self.assertEqual(self.changed(False)["commands"], [])

    def test_setup_roaming_never_saved(self):
        """test that roaming writes enabled when the setting has never been saved, as the page does on save"""
        self.load_fixtures()
        with set_module_args(dict(roaming=True)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set roaming='enabled'"])
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/webgui/roaming"), "enabled")

    def test_setup_console(self):
        """test the console options: set, again (no change), then the serial terminal and the console menu password off"""
        self.load_fixtures()
        args = dict(enableserial=True, serialspeed=9600, primaryconsole="video", disableconsolemenu=True)
        with set_module_args(dict(args, _ansible_diff=True)):
            result = self.changed(True)
        self.assertEqual(
            result["commands"], ["update setup general set enableserial=True, serialspeed='9600', primaryconsole='video', disableconsolemenu=True"]
        )
        self.assertEqual(result["diff"]["after"]["serialspeed"], "9600")
        self.assertNotIn("serialspeed", result["diff"]["before"])
        system = ET.parse(self.tmp_file).find("system")
        for field in ("enableserial", "disableconsolemenu"):
            self.assertIsNotNone(system.find(field))
            self.assertFalse(system.find(field).text)
        self.assertEqual(system.findtext("serialspeed"), "9600")
        self.assertEqual(system.findtext("primaryconsole"), "video")
        # What the page runs for the console: console_configure(), once, and no webConfigurator restart
        cmd = self.phpshell.call_args[0][0]
        self.assertEqual(cmd.count("console_configure();"), 1)
        self.assertLess(cmd.index("filter_configure();"), cmd.index("console_configure();"))
        self.assertNotIn("restart_GUI();", cmd)
        self.phpshell.reset_mock()
        with set_module_args(args):
            self.assertEqual(self.changed(False)["commands"], [])
        self.phpshell.assert_not_called()
        with set_module_args(dict(enableserial=False, disableconsolemenu=False)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set enableserial=False, disableconsolemenu=False"])
        system = ET.parse(self.tmp_file).find("system")
        self.assertIsNone(system.find("enableserial"))
        self.assertIsNone(system.find("disableconsolemenu"))
        self.assertEqual(system.findtext("serialspeed"), "9600")
        self.assertEqual(system.findtext("primaryconsole"), "video")
        self.assertIn("console_configure();", self.phpshell.call_args[0][0])
        with set_module_args(dict(serialspeed=115200, primaryconsole="serial")):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set serialspeed='115200', primaryconsole='serial'"])

    def test_setup_console_invalid(self):
        """test setup serialspeed and primaryconsole with values the page does not offer"""
        self.load_fixtures()
        for param, value in (("serialspeed", 1234), ("primaryconsole", "usb")):
            with set_module_args({param: value}):
                self.assertIn(param, self.failed()["msg"])
        self.assertFalse(self.load_xml_result())

    def test_setup_user_manager_settings(self):
        """test pwhash and auth_refresh_time: set with nothing to apply, again (no change), then changed"""
        self.load_fixtures()
        with set_module_args(dict(pwhash="sha512", auth_refresh_time=60, _ansible_diff=True)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set pwhash='sha512', auth_refresh_time='60'"])
        self.assertEqual(result["diff"]["after"]["webgui"]["pwhash"], "sha512")
        webgui = ET.parse(self.tmp_file).find("system/webgui")
        self.assertEqual(webgui.findtext("pwhash"), "sha512")
        self.assertEqual(webgui.findtext("auth_refresh_time"), "60")
        # pfSense reads them when it sets a password and when it checks the groups of a user: nothing to apply
        self.phpshell.assert_not_called()
        with set_module_args(dict(pwhash="sha512", auth_refresh_time=60)):
            self.assertEqual(self.changed(False)["commands"], [])
        # 0 is a valid time, stored as the page stores it
        with set_module_args(dict(pwhash="bcrypt", auth_refresh_time=0)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set pwhash='bcrypt', auth_refresh_time='0'"])
        webgui = ET.parse(self.tmp_file).find("system/webgui")
        self.assertEqual(webgui.findtext("pwhash"), "bcrypt")
        self.assertEqual(webgui.findtext("auth_refresh_time"), "0")
        self.phpshell.assert_not_called()

    def test_setup_pwhash_never_saved(self):
        """test that bcrypt is written when pwhash has never been saved, as the page does on save"""
        self.load_fixtures()
        with set_module_args(dict(pwhash="bcrypt")):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set pwhash='bcrypt'"])
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/webgui/pwhash"), "bcrypt")
        self.phpshell.assert_not_called()

    def test_setup_user_manager_settings_invalid(self):
        """test setup pwhash and auth_refresh_time with values the page refuses"""
        self.load_fixtures()
        for value in (-1, 3601):
            with set_module_args(dict(auth_refresh_time=value)):
                self.assertEqual(self.failed()["msg"], "auth_refresh_time must be a number of seconds from 0 to 3600.")
        with set_module_args(dict(pwhash="md5")):
            self.assertIn("pwhash", self.failed()["msg"])
        self.assertFalse(self.load_xml_result())

    def test_setup_admin_access_like_a_saved_page(self):
        """test the options on the fields a save of Admin Access and User Manager > Settings leaves: no change, then a few changes"""
        self.load_fixtures()
        tree = ET.parse(self.tmp_file)
        system = tree.find("system")
        webgui = system.find("webgui")
        webgui.find("protocol").text = "https"
        for field, value in (("max_procs", "2"), ("roaming", "enabled"), ("pwhash", "bcrypt"), ("session_timeout", "240")):
            ET.SubElement(webgui, field).text = value
        for field, value in (("serialspeed", "115200"), ("primaryconsole", "video")):
            ET.SubElement(system, field).text = value
        tree.write(self.tmp_file)
        args = dict(
            webguiproto="https",
            max_procs=2,
            disablehttpredirect=False,
            disablehsts=False,
            ocsp_staple=False,
            loginautocomplete=True,
            quietlogin=False,
            roaming=True,
            noantilockout=False,
            pagenamefirst=False,
            enableserial=False,
            serialspeed=115200,
            primaryconsole="video",
            disableconsolemenu=False,
            pwhash="bcrypt",
        )
        with set_module_args(args):
            self.assertEqual(self.changed(False)["commands"], [])
        self.assertFalse(self.load_xml_result())
        with set_module_args(dict(args, loginautocomplete=False, disableconsolemenu=True)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set loginautocomplete=False, disableconsolemenu=True"])
        cmd = self.phpshell.call_args[0][0]
        self.assertIn("filter_configure();", cmd)
        self.assertIn("console_configure();", cmd)
        self.assertNotIn("restart_GUI();", cmd)
        self.assertNotIn("system_hostname_configure();", cmd)

    def ssh_section(self):
        """return the ssh section of the saved configuration"""
        return ET.parse(self.tmp_file).find("system/ssh")

    def test_setup_ssh_enable(self):
        """test setup ssh_enable: on (set in the fixture, no change), off, again (no change), then on"""
        self.load_fixtures()
        with set_module_args(dict(ssh_enable=True)):
            self.assertEqual(self.changed(False)["commands"], [])
        with set_module_args(dict(ssh_enable=False, _ansible_diff=True)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set ssh_enable=False"])
        self.assertEqual(result["diff"]["before"]["ssh"], {"enable": "enabled"})
        # The page removes the field and leaves the section
        self.assertIsNotNone(self.ssh_section())
        self.assertIsNone(self.ssh_section().find("enable"))
        # What the page runs: the filter reload drops the SSH port from the anti-lockout rule, and restart_SSHD() stops sshd
        cmd = self.phpshell.call_args[0][0]
        self.assertLess(cmd.index("filter_configure();"), cmd.index("restart_SSHD();"))
        self.assertEqual(cmd.count("restart_SSHD();"), 1)
        self.assertNotIn("restart_GUI();", cmd)
        self.phpshell.reset_mock()
        with set_module_args(dict(ssh_enable=False)):
            self.assertEqual(self.changed(False)["commands"], [])
        self.phpshell.assert_not_called()
        # Another setting, with the ssh section left without fields
        with set_module_args(dict(hostname="acme")):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set hostname='acme'"])
        self.assertNotIn("restart_SSHD();", self.phpshell.call_args[0][0])
        with set_module_args(dict(ssh_enable=True)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set ssh_enable=True"])
        self.assertEqual(self.ssh_section().findtext("enable"), "enabled")
        self.assertIn("restart_SSHD();", self.phpshell.call_args[0][0])

    def test_setup_ssh_port(self):
        """test setup ssh_port: set, again (no change), changed, then back to 22 with 0"""
        self.load_fixtures()
        with set_module_args(dict(ssh_port=2222, _ansible_diff=True)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set ssh_port='2222'"])
        self.assertEqual(result["diff"]["after"]["ssh"], {"enable": "enabled", "port": "2222"})
        self.assertEqual(self.ssh_section().findtext("port"), "2222")
        self.assertEqual(self.ssh_section().findtext("enable"), "enabled")
        cmd = self.phpshell.call_args[0][0]
        self.assertLess(cmd.index("filter_configure();"), cmd.index("restart_SSHD();"))
        self.phpshell.reset_mock()
        with set_module_args(dict(ssh_port=2222)):
            self.assertEqual(self.changed(False)["commands"], [])
        self.phpshell.assert_not_called()
        with set_module_args(dict(ssh_port=65535)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set ssh_port='65535'"])
        self.assertIn("restart_SSHD();", self.phpshell.call_args[0][0])
        with set_module_args(dict(ssh_port=0)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set ssh_port=none"])
        self.assertIsNone(self.ssh_section().find("port"))
        self.assertEqual(self.ssh_section().findtext("enable"), "enabled")
        self.assertIn("restart_SSHD();", self.phpshell.call_args[0][0])
        self.phpshell.reset_mock()
        with set_module_args(dict(ssh_port=0)):
            self.assertEqual(self.changed(False)["commands"], [])
        self.phpshell.assert_not_called()

    def test_setup_ssh_port_empty(self):
        """test that 0 removes an empty port element without restarting sshd, as sshd reads it as port 22"""
        self.load_fixtures()
        tree = ET.parse(self.tmp_file)
        ET.SubElement(tree.find("system/ssh"), "port")
        tree.write(self.tmp_file)
        with set_module_args(dict(ssh_port=0)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set ssh_port=none"])
        self.assertIsNone(self.ssh_section().find("port"))
        self.assertNotIn("restart_SSHD();", self.phpshell.call_args[0][0])

    def test_setup_ssh_port_invalid(self):
        """test setup ssh_port values the web form does not accept"""
        self.load_fixtures()
        for value in (-1, 65536):
            with set_module_args(dict(ssh_port=value)):
                self.assertEqual(self.failed()["msg"], "ssh_port must be 0 (pfSense's default port, 22) or a port number from 1 to 65535.")
        with set_module_args(dict(ssh_port="ssh")):
            self.assertIn("cannot be converted to an int", self.failed()["msg"])
        self.assertFalse(self.load_xml_result())

    def test_setup_ssh_auth(self):
        """test setup ssh_auth: each value as the page stores it, again (no change), then back to the default"""
        self.load_fixtures()
        with set_module_args(dict(ssh_auth="password_or_key")):
            self.assertEqual(self.changed(False)["commands"], [])
        self.phpshell.assert_not_called()
        for value, stored in (("key_only", "enabled"), ("password_and_key", "both")):
            with self.subTest(value=value):
                self.phpshell.reset_mock()
                with set_module_args(dict(ssh_auth=value)):
                    result = self.changed(True)
                self.assertEqual(result["commands"], ["update setup general set ssh_auth='{0}'".format(value)])
                self.assertEqual(self.ssh_section().findtext("sshdkeyonly"), stored)
                self.assertIn("restart_SSHD();", self.phpshell.call_args[0][0])
                self.phpshell.reset_mock()
                with set_module_args(dict(ssh_auth=value)):
                    self.assertEqual(self.changed(False)["commands"], [])
                self.phpshell.assert_not_called()
        with set_module_args(dict(ssh_auth="password_or_key")):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set ssh_auth='password_or_key'"])
        self.assertIsNone(self.ssh_section().find("sshdkeyonly"))
        self.assertEqual(self.ssh_section().findtext("enable"), "enabled")
        self.assertIn("restart_SSHD();", self.phpshell.call_args[0][0])

    def test_setup_ssh_auth_stored_values(self):
        """test that sshd reads any stored value but both as key only: an empty field is a change to remove, with a restart"""
        for stored in ("", "disabled"):
            with self.subTest(stored=stored):
                self.load_fixtures()
                tree = ET.parse(self.tmp_file)
                ET.SubElement(tree.find("system/ssh"), "sshdkeyonly").text = stored
                tree.write(self.tmp_file)
                with set_module_args(dict(ssh_auth="password_or_key")):
                    result = self.changed(True)
                self.assertEqual(result["commands"], ["update setup general set ssh_auth='password_or_key'"])
                self.assertIsNone(self.ssh_section().find("sshdkeyonly"))
                self.assertIn("restart_SSHD();", self.phpshell.call_args[0][0])

    def test_setup_ssh_auth_invalid(self):
        """test setup ssh_auth with a value the page does not offer"""
        self.load_fixtures()
        with set_module_args(dict(ssh_auth="enabled")):
            self.assertIn("ssh_auth", self.failed()["msg"])
        self.assertFalse(self.load_xml_result())

    def test_setup_ssh_agentforwarding(self):
        """test setup ssh_agentforwarding: off (absent in the fixture), on, again (no change), then off"""
        self.load_fixtures()
        with set_module_args(dict(ssh_agentforwarding=False)):
            self.assertEqual(self.changed(False)["commands"], [])
        with set_module_args(dict(ssh_agentforwarding=True)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set ssh_agentforwarding=True"])
        self.assertEqual(self.ssh_section().findtext("sshdagentforwarding"), "enabled")
        self.assertIn("restart_SSHD();", self.phpshell.call_args[0][0])
        self.phpshell.reset_mock()
        with set_module_args(dict(ssh_agentforwarding=True)):
            self.assertEqual(self.changed(False)["commands"], [])
        self.phpshell.assert_not_called()
        with set_module_args(dict(ssh_agentforwarding=False)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set ssh_agentforwarding=False"])
        self.assertIsNone(self.ssh_section().find("sshdagentforwarding"))
        self.assertEqual(self.ssh_section().findtext("enable"), "enabled")
        self.assertIn("restart_SSHD();", self.phpshell.call_args[0][0])

    def test_setup_ssh_section_absent(self):
        """test the SSH options without an ssh section: the defaults are no change, then the section is created"""
        self.load_fixtures()
        tree = ET.parse(self.tmp_file)
        system = tree.find("system")
        system.remove(system.find("ssh"))
        tree.write(self.tmp_file)
        defaults = dict(ssh_enable=False, ssh_port=0, ssh_auth="password_or_key", ssh_agentforwarding=False)
        with set_module_args(defaults):
            self.assertEqual(self.changed(False)["commands"], [])
        self.assertFalse(self.load_xml_result())
        with set_module_args(dict(defaults, ssh_enable=True, ssh_port=2222)):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update setup general set ssh_enable=True, ssh_port='2222'"])
        self.assertEqual(self.ssh_section().findtext("enable"), "enabled")
        self.assertEqual(self.ssh_section().findtext("port"), "2222")
        self.assertIn("restart_SSHD();", self.phpshell.call_args[0][0])

    def test_setup_ssh_diff_keeps_managed_fields(self):
        """test that the diff of the ssh section shows the fields the module manages, and that the other fields are kept"""
        self.load_fixtures()
        tree = ET.parse(self.tmp_file)
        ET.SubElement(tree.find("system/ssh"), "other").text = "kept"
        tree.write(self.tmp_file)
        with set_module_args(dict(ssh_auth="key_only", _ansible_diff=True)):
            result = self.changed(True)
        self.assertEqual(result["diff"]["before"]["ssh"], {"enable": "enabled"})
        self.assertEqual(result["diff"]["after"]["ssh"], {"enable": "enabled", "sshdkeyonly": "enabled"})
        self.assertEqual(self.ssh_section().findtext("other"), "kept")

    def test_setup_ssh_flags_stored_empty(self):
        """test that an empty enable or agent forwarding field is written as enabled, as the page writes it, without a restart:
        the page and sshd read these fields by presence"""
        for param, field in (("ssh_enable", "enable"), ("ssh_agentforwarding", "sshdagentforwarding")):
            with self.subTest(param=param):
                self.load_fixtures()
                tree = ET.parse(self.tmp_file)
                ssh = tree.find("system/ssh")
                if ssh.find(field) is None:
                    ET.SubElement(ssh, field)
                ssh.find(field).text = None
                tree.write(self.tmp_file)
                with set_module_args({param: True}):
                    self.changed(True)
                self.assertEqual(self.ssh_section().findtext(field), "enabled")
                cmd = self.phpshell.call_args[0][0]
                self.assertIn("filter_configure();", cmd)
                self.assertNotIn("restart_SSHD();", cmd)

    def test_setup_ssh_check_mode(self):
        """test that check mode reports the SSH changes and their diff, without saving or applying them"""
        self.load_fixtures()
        args = dict(ssh_enable=False, ssh_port=2222, ssh_auth="password_and_key", ssh_agentforwarding=True)
        with set_module_args(dict(args, _ansible_check_mode=True, _ansible_diff=True)):
            result = self.changed(True)
        self.assertEqual(
            result["commands"], ["update setup general set ssh_enable=False, ssh_port='2222', ssh_auth='password_and_key', ssh_agentforwarding=True"]
        )
        self.assertEqual(result["diff"]["before"]["ssh"], {"enable": "enabled"})
        self.assertEqual(result["diff"]["after"]["ssh"], {"port": "2222", "sshdkeyonly": "both", "sshdagentforwarding": "enabled"})
        self.assertFalse(self.load_xml_result())
        self.phpshell.assert_not_called()

    def test_setup_ssh_restart_order(self):
        """test that sshd and the webConfigurator restart once each, after the filter reload, sshd first as on the page"""
        self.load_fixtures()
        with set_module_args(dict(ssh_port=2222, ssh_agentforwarding=True, ssh_auth="key_only", webguiport=8443, webguiproto="https")):
            result = self.changed(True)
        self.assertEqual(
            result["commands"],
            ["update setup general set webguiport='8443', webguiproto='https', ssh_port='2222', ssh_auth='key_only', ssh_agentforwarding=True"],
        )
        cmd = self.phpshell.call_args[0][0]
        self.assertEqual(cmd.count("restart_SSHD();"), 1)
        self.assertEqual(cmd.count("restart_GUI();"), 1)
        self.assertLess(cmd.index("filter_configure();"), cmd.index("restart_SSHD();"))
        self.assertLess(cmd.index("restart_SSHD();"), cmd.index("restart_GUI();"))
