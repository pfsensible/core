# Copyright: (c) 2018, Frederic Bor <frederic.bor@wanadoo.fr>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import xml.etree.ElementTree as ET

from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args
from ansible_collections.pfsensible.core.plugins.modules import pfsense_ipsec
from ansible_collections.pfsensible.core.plugins.module_utils.ipsec import PFSenseIpsecModule
from .pfsense_module import TestPFSenseModule

REDACTED = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"


class TestPFSenseIpsecModule(TestPFSenseModule):
    module = pfsense_ipsec

    def __init__(self, *args, **kwargs):
        super(TestPFSenseIpsecModule, self).__init__(*args, **kwargs)
        self.pfmodule = PFSenseIpsecModule
        # remove the phase 1 and phase 2 entries of the fixture
        self.no_tunnel = False

    def get_config_file(self):
        """get config file"""

        return "pfsense_ipsec_config.xml"

    ##############
    # tests utils
    #
    def load_fixtures(self):
        """loading data, without the tunnels when the test asks for it"""
        super(TestPFSenseIpsecModule, self).load_fixtures()
        if self.no_tunnel:
            tree = ET.parse(self.tmp_file)
            ipsec_elt = tree.getroot().find("ipsec")
            for elt in ipsec_elt.findall("phase1") + ipsec_elt.findall("phase2"):
                ipsec_elt.remove(elt)
            tree.write(self.tmp_file)

    def get_target_elt(self, obj, absent=False, module_result=None):
        """get the generated ipsec xml definition"""
        elt_filter = {}
        elt_filter["descr"] = obj["descr"]

        return self.assert_has_xml_tag("ipsec", elt_filter, absent=absent)

    @staticmethod
    def caref(descr):
        """return refid for ca"""
        if descr == "test ca":
            return "5db509cfed87d"
        if descr == "test ca copy":
            return "5db509cfed87e"
        return ""

    @staticmethod
    def certref(descr):
        """return refid for cert"""
        if descr == "webConfigurator default (5c00e5f9029df)":
            return "5c00e5f9029df"
        if descr == "webConfigurator default copy":
            return "5c00e5f9029de"
        return ""

    def check_target_elt(self, obj, target_elt):
        """test the xml definition of ipsec elt"""

        # bools
        if obj.get("disabled"):
            self.assert_xml_elt_is_none_or_empty(target_elt, "disabled")
        else:
            self.assert_not_find_xml_elt(target_elt, "disabled")

        self.check_param_bool(obj, target_elt, "gw_duplicates")
        self.check_param_equal_or_not_find(obj, target_elt, "nattport")
        for param in ["rand_time", "reauth_time", "rekey_time"]:
            if obj.get(param):
                self.check_param_equal(obj, target_elt, "rekey_time")
                self.check_param_equal(obj, target_elt, "reauth_time")
                self.check_param_equal(obj, target_elt, "rand_time")

        # Added in 2.5.2
        if obj.get("startaction"):
            self.assert_xml_elt_equal(target_elt, "startaction", obj["startaction"])
        if obj.get("closeaction"):
            self.assert_xml_elt_equal(target_elt, "closeaction", obj["closeaction"])

        self.assert_not_find_xml_elt(target_elt, "reauth_enable")
        self.assert_not_find_xml_elt(target_elt, "disable_reauth")

        if obj.get("splitconn"):
            self.assert_xml_elt_is_none_or_empty(target_elt, "splitconn")
        else:
            self.assert_not_find_xml_elt(target_elt, "splitconn")

        # Stored as the web GUI does: yes, or removed
        if obj.get("prfselect_enable"):
            self.assert_xml_elt_equal(target_elt, "prfselect_enable", "yes")
        elif obj.get("prfselect_enable") is False:
            self.assert_not_find_xml_elt(target_elt, "prfselect_enable")

        if obj.get("enable_dpd") is None or obj.get("enable_dpd"):
            if obj.get("dpd_delay") is not None:
                self.assert_xml_elt_equal(target_elt, "dpd_delay", obj["dpd_delay"])
            else:
                self.assert_xml_elt_equal(target_elt, "dpd_delay", "10")

            if obj.get("dpd_maxfail") is not None:
                self.assert_xml_elt_equal(target_elt, "dpd_maxfail", obj["dpd_maxfail"])
            else:
                self.assert_xml_elt_equal(target_elt, "dpd_maxfail", "5")
        else:
            self.assert_not_find_xml_elt(target_elt, "dpd_delay")
            self.assert_not_find_xml_elt(target_elt, "dpd_maxfail")

        if obj.get("mobike"):
            self.assert_xml_elt_equal(target_elt, "mobike", obj["mobike"])

        # iketype & mode
        self.assert_xml_elt_equal(target_elt, "iketype", obj["iketype"])
        if obj.get("mode") is not None:
            self.assert_xml_elt_equal(target_elt, "mode", obj["mode"])

        if obj.get("nat_traversal") is not None:
            self.assert_xml_elt_equal(target_elt, "nat_traversal", obj["nat_traversal"])
        else:
            self.assert_xml_elt_equal(target_elt, "nat_traversal", "on")

        # auth
        self.assert_xml_elt_equal(target_elt, "authentication_method", obj["authentication_method"])
        if obj["authentication_method"] == "rsasig":
            self.assert_xml_elt_equal(target_elt, "certref", self.certref(obj["certificate"]))
            self.assert_xml_elt_equal(target_elt, "caref", self.caref(obj["certificate_authority"]))
            self.assert_xml_elt_is_none_or_empty(target_elt, "pre-shared-key")
        else:
            self.assert_xml_elt_is_none_or_empty(target_elt, "certref")
            self.assert_xml_elt_is_none_or_empty(target_elt, "caref")
            self.assert_xml_elt_equal(target_elt, "pre-shared-key", obj["preshared_key"])

        # ids
        if obj.get("myid_type") is not None:
            self.assert_xml_elt_equal(target_elt, "myid_type", obj["myid_type"])
        else:
            self.assert_xml_elt_equal(target_elt, "myid_type", "myaddress")
        if obj.get("myid_data") is not None:
            self.assert_xml_elt_equal(target_elt, "myid_data", obj["myid_data"])

        if obj.get("peerid_type") is not None:
            self.assert_xml_elt_equal(target_elt, "peerid_type", obj["peerid_type"])
        else:
            self.assert_xml_elt_equal(target_elt, "peerid_type", "peeraddress")
        if obj.get("peerid_data") is not None:
            self.assert_xml_elt_equal(target_elt, "peerid_data", obj["peerid_data"])

        # misc
        self.assert_xml_elt_equal(target_elt, "interface", self.unalias_interface(obj["interface"]))

        if obj.get("protocol") is not None:
            self.assert_xml_elt_equal(target_elt, "protocol", obj["protocol"])
        else:
            self.assert_xml_elt_equal(target_elt, "protocol", "inet")
        self.assert_xml_elt_equal(target_elt, "remote-gateway", obj["remote_gateway"])

        if obj.get("lifetime") is not None:
            self.assert_xml_elt_equal(target_elt, "lifetime", obj["lifetime"])
        else:
            self.assert_xml_elt_equal(target_elt, "lifetime", "28800")

    ##############
    # tests
    #
    def test_ipsec_create_ikev2(self):
        """test creation of a new ipsec tunnel with 2.5.2 params"""
        ipsec = dict(
            descr="new_tunnel",
            interface="lan_100",
            remote_gateway="1.2.3.4",
            nattport=4501,
            iketype="ikev2",
            authentication_method="pre_shared_key",
            preshared_key="1234",
            gw_duplicates=True,
            rekey_time=2500,
            reauth_time=2600,
            rand_time=2700,
        )
        command = (
            "create ipsec 'new_tunnel', iketype='ikev2', protocol='inet', interface='lan_100', remote_gateway='1.2.3.4', nattport='4501', "
            "authentication_method='pre_shared_key', preshared_key='1234', myid_type='myaddress', peerid_type='peeraddress', lifetime='28800', "
            "rekey_time='2500', reauth_time='2600', rand_time='2700', "
            "mobike='off', gw_duplicates=True, startaction='', closeaction='', nat_traversal='on', enable_dpd=True, dpd_delay='10', dpd_maxfail='5'"
        )
        self.do_module_test(ipsec, command=command)

    def test_ipsec_create_ikev1(self):
        """test creation of a new ipsec tunnel"""
        ipsec = dict(
            descr="new_tunnel",
            interface="lan_100",
            remote_gateway="1.2.3.4",
            iketype="ikev1",
            authentication_method="pre_shared_key",
            preshared_key="1234",
            mode="main",
            startaction="none",
            closeaction="none",
        )
        command = (
            "create ipsec 'new_tunnel', iketype='ikev1', mode='main', protocol='inet', interface='lan_100', remote_gateway='1.2.3.4', "
            "authentication_method='pre_shared_key', preshared_key='1234', myid_type='myaddress', peerid_type='peeraddress', lifetime='28800', "
            "startaction='none', closeaction='none', nat_traversal='on', enable_dpd=True, dpd_delay='10', dpd_maxfail='5'"
        )
        self.do_module_test(ipsec, command=command)

    def test_ipsec_create_vip_descr(self):
        """test creation of a new ipsec tunnel with vip: interface name"""
        ipsec = dict(
            descr="new_tunnel",
            interface="vip:WAN CARP",
            remote_gateway="1.2.3.4",
            iketype="ikev1",
            authentication_method="pre_shared_key",
            preshared_key="1234",
            mode="main",
            startaction="start",
            closeaction="start",
        )
        command = (
            "create ipsec 'new_tunnel', iketype='ikev1', mode='main', protocol='inet', interface='vip:WAN CARP', remote_gateway='1.2.3.4', "
            "authentication_method='pre_shared_key', preshared_key='1234', myid_type='myaddress', peerid_type='peeraddress', lifetime='28800', "
            "startaction='start', closeaction='start', "
            "nat_traversal='on', enable_dpd=True, dpd_delay='10', dpd_maxfail='5'"
        )
        self.do_module_test(ipsec, command=command)

    def test_ipsec_create_vip_subnet(self):
        """test creation of a new ipsec tunnel with vip: interface address"""
        ipsec = dict(
            descr="new_tunnel",
            interface="vip:151.25.19.11",
            remote_gateway="1.2.3.4",
            iketype="ikev1",
            authentication_method="pre_shared_key",
            preshared_key="1234",
            mode="main",
            startaction="trap",
            closeaction="trap",
        )
        command = (
            "create ipsec 'new_tunnel', iketype='ikev1', mode='main', protocol='inet', interface='vip:151.25.19.11', remote_gateway='1.2.3.4', "
            "authentication_method='pre_shared_key', preshared_key='1234', myid_type='myaddress', peerid_type='peeraddress', lifetime='28800', "
            "startaction='trap', closeaction='trap', nat_traversal='on', enable_dpd=True, dpd_delay='10', dpd_maxfail='5'"
        )
        self.do_module_test(ipsec, command=command)

    def test_ipsec_create_vip_inexistent(self):
        """test creation of a new ipsec tunnel with a vip: interface that does not exist"""
        ipsec = dict(
            descr="new_tunnel",
            interface="vip:no such vip",
            remote_gateway="1.2.3.4",
            iketype="ikev2",
            authentication_method="pre_shared_key",
            preshared_key="1234",
        )
        msg = 'Cannot find virtual IP "no such vip".'
        self.do_module_test(ipsec, msg=msg, failed=True)

    def test_ipsec_create_vip_inexistent_first_tunnel(self):
        """test creation of the first ipsec tunnel with a vip: interface that does not exist"""
        self.no_tunnel = True
        ipsec = dict(
            descr="new_tunnel",
            interface="vip:no such vip",
            remote_gateway="1.2.3.4",
            iketype="ikev2",
            authentication_method="pre_shared_key",
            preshared_key="1234",
        )
        msg = 'Cannot find virtual IP "no such vip".'
        self.do_module_test(ipsec, msg=msg, failed=True)

    def test_ipsec_create_auto(self):
        """test creation of a new ipsec tunnel"""
        ipsec = dict(
            descr="new_tunnel",
            interface="lan_100",
            remote_gateway="1.2.3.4",
            iketype="auto",
            authentication_method="pre_shared_key",
            preshared_key="1234",
            mode="main",
        )
        command = (
            "create ipsec 'new_tunnel', iketype='auto', mode='main', protocol='inet', interface='lan_100', remote_gateway='1.2.3.4', "
            "authentication_method='pre_shared_key', preshared_key='1234', myid_type='myaddress', peerid_type='peeraddress', lifetime='28800', "
            "startaction='', closeaction='', nat_traversal='on', enable_dpd=True, dpd_delay='10', dpd_maxfail='5'"
        )
        self.do_module_test(ipsec, command=command)

    def test_ipsec_delete(self):
        """test deletion of an ipsec"""
        ipsec = dict(descr="test_tunnel", state="absent")
        command = "delete ipsec 'test_tunnel'"
        self.do_module_test(ipsec, delete=True, command=command)

    def test_ipsec_update_noop(self):
        """test not updating a ipsec"""
        ipsec = dict(
            descr="test_tunnel", interface="lan_100", remote_gateway="1.2.4.8", iketype="ikev2", authentication_method="pre_shared_key", preshared_key="1234"
        )
        self.do_module_test(ipsec, changed=False)

    def test_ipsec_update_interface_to_gateway_group(self):
        self.load_fixtures()
        ipsec = dict(
            descr="test_tunnel",
            interface="WAN_FAILOVER",
            remote_gateway="1.2.4.8",
            iketype="ikev2",
            authentication_method="pre_shared_key",
            preshared_key="1234",
        )
        with set_module_args(dict(ipsec, _ansible_check_mode=True)):
            preview = self.changed(True)
        self.assertEqual(preview["diff"]["after"]["interface"], "WAN_FAILOVER")
        self.phpshell.assert_not_called()

        with set_module_args(ipsec):
            self.changed(True)
            self.changed(False)
        self.assertEqual(ET.parse(self.tmp_file).findtext("ipsec/phase1[descr='test_tunnel']/interface"), "WAN_FAILOVER")
        self.assertEqual(self.phpshell.call_count, 1)

    def test_ipsec_update_ike(self):
        """test updating ike"""
        ipsec = dict(
            descr="test_tunnel",
            interface="lan_100",
            remote_gateway="1.2.4.8",
            iketype="ikev1",
            authentication_method="pre_shared_key",
            preshared_key="1234",
            mode="main",
        )
        command = "update ipsec 'test_tunnel' set iketype='ikev1', mode='main'"
        self.do_module_test(ipsec, command=command)

    def test_ipsec_update_gw(self):
        """test updating gw"""
        ipsec = dict(
            descr="test_tunnel", interface="lan_100", remote_gateway="1.2.3.5", iketype="ikev2", authentication_method="pre_shared_key", preshared_key="1234"
        )
        command = "update ipsec 'test_tunnel' set remote_gateway='1.2.3.5'"
        self.do_module_test(ipsec, command=command)

    def test_ipsec_update_auth(self):
        """test updating auth"""
        ipsec = dict(
            descr="test_tunnel",
            interface="lan_100",
            remote_gateway="1.2.4.8",
            iketype="ikev2",
            authentication_method="rsasig",
            certificate="webConfigurator default (5c00e5f9029df)",
            certificate_authority="test ca",
        )
        command = (
            "update ipsec 'test_tunnel' set authentication_method='rsasig', "
            "certificate='webConfigurator default (5c00e5f9029df)', certificate_authority='test ca'"
        )
        self.do_module_test(ipsec, command=command)

    def test_ipsec_update_cert(self):
        """test updating certificates"""
        ipsec = dict(
            descr="test_tunnel2",
            interface="lan_100",
            remote_gateway="1.2.3.6",
            iketype="ikev2",
            authentication_method="rsasig",
            certificate="webConfigurator default copy",
            certificate_authority="test ca copy",
        )
        command = "update ipsec 'test_tunnel2' set certificate='webConfigurator default copy', certificate_authority='test ca copy'"
        self.do_module_test(ipsec, command=command)

    def test_ipsec_diff_hides_preshared_key(self):
        """test that the diff hides the pre-shared keys and only shows whether they change"""
        ipsec = dict(descr="test_tunnel", interface="lan_100", remote_gateway="1.2.4.8", iketype="ikev2", authentication_method="pre_shared_key")
        for preshared_key, before in (("1234", REDACTED), ("rotated-key", "(previous value)")):
            with set_module_args(self.args_from_var(dict(ipsec, preshared_key=preshared_key, lifetime=3600), _ansible_diff=True)):
                result = self.execute_module(changed=True)
            self.assertNotIn("'1234'", repr(result))
            self.assertEqual(result["diff"]["before"]["pre-shared-key"], before)
            self.assertEqual(result["diff"]["after"]["pre-shared-key"], REDACTED)
            self.assertEqual(result["diff"]["after"]["lifetime"], "3600")

    def test_ipsec_diff_hides_removed_preshared_key(self):
        """test that the diff hides the pre-shared key replaced by certificates"""
        ipsec = dict(
            descr="test_tunnel",
            interface="lan_100",
            remote_gateway="1.2.4.8",
            iketype="ikev2",
            authentication_method="rsasig",
            certificate="webConfigurator default (5c00e5f9029df)",
            certificate_authority="test ca",
        )
        with set_module_args(self.args_from_var(ipsec, _ansible_diff=True)):
            result = self.execute_module(changed=True)
        self.assertNotIn("'1234'", repr(result))
        self.assertEqual(result["diff"]["before"]["pre-shared-key"], REDACTED)
        self.assertEqual(result["diff"]["after"]["pre-shared-key"], "")

    def test_ipsec_diff_hides_pkcs11_pin(self):
        """test that the diff hides the PIN of a PKCS#11 token"""
        self.load_fixtures()
        tree = ET.parse(self.tmp_file)
        ET.SubElement(tree.find("ipsec/phase1[descr='test_tunnel']"), "pkcs11pin").text = "token-pin"
        tree.write(self.tmp_file, encoding="utf-8")
        ipsec = dict(
            descr="test_tunnel",
            interface="lan_100",
            remote_gateway="1.2.4.8",
            iketype="ikev2",
            authentication_method="pre_shared_key",
            preshared_key="1234",
            lifetime=3600,
        )
        with set_module_args(self.args_from_var(ipsec, _ansible_diff=True)):
            result = self.changed(True)
        self.assertNotIn("token-pin", repr(result))
        self.assertEqual(result["diff"]["before"]["pkcs11pin"], REDACTED)
        self.assertEqual(result["diff"]["after"]["pkcs11pin"], REDACTED)

    def test_disable_and_restore_dpd(self):
        ipsec = dict(
            descr="test_tunnel", interface="lan_100", remote_gateway="1.2.4.8", iketype="ikev2", authentication_method="pre_shared_key", preshared_key="1234"
        )
        path = "ipsec/phase1[descr='test_tunnel']"
        with set_module_args(dict(ipsec, enable_dpd=False, _ansible_check_mode=True)):
            preview = self.execute_module(changed=True)
            self.assertNotIn("dpd_delay", preview["diff"]["after"])
            self.assertEqual(ET.parse(self.tmp_file).find(path).findtext("dpd_delay"), "10")
            self.phpshell.assert_not_called()

        with set_module_args(dict(ipsec, enable_dpd=False)):
            result = self.changed(True)
            self.assertEqual(result["commands"], ["update ipsec 'test_tunnel' set enable_dpd=False"])
            self.changed(False)
        phase1 = ET.parse(self.tmp_file).find(path)
        for field in ("dpd_delay", "dpd_maxfail", "enable_dpd"):
            self.assertIsNone(phase1.find(field))
        with set_module_args(ipsec):
            self.changed(True)
            self.changed(False)
        phase1 = ET.parse(self.tmp_file).find(path)
        self.assertEqual(phase1.findtext("dpd_delay"), "10")
        self.assertEqual(phase1.findtext("dpd_maxfail"), "5")

    def test_disable_ikev2_reauth(self):
        ipsec = dict(
            descr="test_tunnel", interface="lan_100", remote_gateway="1.2.4.8", iketype="ikev2", authentication_method="pre_shared_key", preshared_key="1234"
        )
        self.load_fixtures()
        path = "ipsec/phase1[descr='test_tunnel']"
        tree = ET.parse(self.tmp_file)
        phase1 = tree.find(path)
        phase1.find("reauth_time").text = "300"
        ET.SubElement(phase1, "disable_reauth").text = "yes"
        ET.SubElement(phase1, "reauth_enable")
        tree.write(self.tmp_file)
        with set_module_args(dict(ipsec, disable_reauth=True)):
            self.changed(True)
            self.changed(False)
        phase1 = ET.parse(self.tmp_file).find(path)
        self.assertEqual(phase1.findtext("reauth_time"), "0")
        self.assertIsNone(phase1.find("disable_reauth"))
        self.assertIsNone(phase1.find("reauth_enable"))
        with set_module_args(dict(ipsec, reauth_time=300)):
            self.changed(True)
        with set_module_args(ipsec):
            self.changed(False)
        self.assertEqual(ET.parse(self.tmp_file).find(path).findtext("reauth_time"), "300")

    def test_conflicting_reauth_time(self):
        ipsec = dict(
            descr="test_tunnel", interface="lan_100", remote_gateway="1.2.4.8", iketype="ikev2", authentication_method="pre_shared_key", preshared_key="1234"
        )
        with set_module_args(dict(ipsec, disable_reauth=True, reauth_time=300)):
            self.execute_module(failed=True, msg="disable_reauth cannot be used with a nonzero reauth_time.")
        self.phpshell.assert_not_called()

    def test_ipsec_create_prfselect_enable(self):
        """test creation of a new ipsec tunnel with manual PRF selection"""
        ipsec = dict(
            descr="new_tunnel",
            interface="lan_100",
            remote_gateway="1.2.3.4",
            iketype="ikev2",
            authentication_method="pre_shared_key",
            preshared_key="1234",
            prfselect_enable=True,
        )
        command = (
            "create ipsec 'new_tunnel', iketype='ikev2', protocol='inet', interface='lan_100', remote_gateway='1.2.3.4', "
            "authentication_method='pre_shared_key', preshared_key='1234', myid_type='myaddress', peerid_type='peeraddress', lifetime='28800', "
            "mobike='off', prfselect_enable=True, startaction='', closeaction='', nat_traversal='on', enable_dpd=True, dpd_delay='10', dpd_maxfail='5'"
        )
        self.do_module_test(ipsec, command=command)

    def write_prfselect_enable(self, value):
        """the fixture, with prfselect_enable set on test_tunnel"""
        self.load_fixtures()
        tree = ET.parse(self.tmp_file)
        ET.SubElement(tree.find("ipsec/phase1[descr='test_tunnel']"), "prfselect_enable").text = value
        tree.write(self.tmp_file, encoding="utf-8")

    def stored_prfselect_enable(self):
        """prfselect_enable of test_tunnel, as config.xml holds it"""
        return ET.parse(self.tmp_file).find("ipsec/phase1[descr='test_tunnel']").findtext("prfselect_enable")

    def test_ipsec_update_prfselect_enable(self):
        """enabling manual PRF selection stores yes, as the web GUI does, and disabling it removes the field"""
        ipsec = dict(
            descr="test_tunnel", interface="lan_100", remote_gateway="1.2.4.8", iketype="ikev2", authentication_method="pre_shared_key", preshared_key="1234"
        )
        with set_module_args(self.args_from_var(dict(ipsec, prfselect_enable=True))):
            result = self.execute_module(changed=True, commands=["update ipsec 'test_tunnel' set prfselect_enable=True"])
            self.changed(False)
        self.assertEqual(result["diff"]["after"]["prfselect_enable"], "yes")
        self.assertEqual(self.stored_prfselect_enable(), "yes")

        with set_module_args(self.args_from_var(dict(ipsec, prfselect_enable=False))):
            result = self.changed(True)
            self.changed(False)
        self.assertEqual(result["commands"], ["update ipsec 'test_tunnel' set prfselect_enable=False"])
        self.assertNotIn("prfselect_enable", result["diff"]["after"])
        self.assertIsNone(self.stored_prfselect_enable())

    def test_ipsec_prfselect_enable_unchanged(self):
        """manual PRF selection set in the web GUI is left as it is when prfselect_enable is not given"""
        ipsec = dict(
            descr="test_tunnel", interface="lan_100", remote_gateway="1.2.4.8", iketype="ikev2", authentication_method="pre_shared_key", preshared_key="1234"
        )
        self.write_prfselect_enable("yes")
        for prfselect_enable in (None, True):
            with self.subTest(prfselect_enable=prfselect_enable), set_module_args(self.args_from_var(dict(ipsec, prfselect_enable=prfselect_enable))):
                self.changed(False)
        self.assertEqual(self.stored_prfselect_enable(), "yes")

    def test_ipsec_duplicate_gw(self):
        """test using a duplicate gw"""
        ipsec = dict(
            descr="new_tunnel",
            interface="lan_100",
            remote_gateway="1.2.4.8",
            iketype="ikev1",
            authentication_method="pre_shared_key",
            preshared_key="1234",
            mode="main",
        )
        msg = 'The remote gateway "1.2.4.8" is already used by phase1 "test_tunnel".'
        self.do_module_test(ipsec, msg=msg, failed=True)
