# Copyright: (c) 2022, Orion Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import xml.etree.ElementTree as ET

from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args
from ansible_collections.pfsensible.core.plugins.modules import pfsense_authserver_radius
from .pfsense_module import TestPFSenseModule, load_fixture

REDACTED = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"


class TestPFSenseAuthserverRADIUSModule(TestPFSenseModule):
    module = pfsense_authserver_radius

    def __init__(self, *args, **kwargs):
        super(TestPFSenseAuthserverRADIUSModule, self).__init__(*args, **kwargs)
        self.config_file = "pfsense_authserver_config.xml"
        self.pfmodule = pfsense_authserver_radius.PFSenseAuthserverRADIUSModule
        # True when DELRADIUS has disable_radius_msg_auth before the test
        self.msg_auth_disabled_before = False

    def load_fixtures(self):
        """loading data, with disable_radius_msg_auth on DELRADIUS if the test needs it"""
        config = load_fixture(self.get_config_file())
        if self.msg_auth_disabled_before:
            nasip = "<radius_nasip_attribute>lan</radius_nasip_attribute>"
            self.assertEqual(config.count(nasip), 1)
            config = config.replace(nasip, nasip + "<disable_radius_msg_auth></disable_radius_msg_auth>")
        with open(self.tmp_file, "w") as config_file:
            config_file.write(config)

    def get_target_elt(self, obj, absent=False, module_result=None):
        """return target elt from XML"""
        root_elt = self.assert_find_xml_elt(self.xml_result, "system")
        result = root_elt.findall("authserver[name='{0}']".format(obj["name"]))
        if len(result) == 1:
            return result[0]
        elif len(result) > 1:
            self.fail("Found multiple authservers for name {0}.".format(obj["name"]))
        else:
            return None

    def check_target_elt(self, obj, target_elt):
        """check XML definition of target elt"""

        urltype = dict({"tcp": "Standard TCP", "starttls": "STARTTLS Encrypted", "ssl": "SSL/TLS Encrypted"})
        self.check_param_equal(obj, target_elt, "name")
        self.assert_xml_elt_match(target_elt, "refid", r"[0-9a-f]{13}")
        self.assert_xml_elt_equal(target_elt, "type", "radius")
        self.check_param_equal(obj, target_elt, "host")
        self.check_param_equal(obj, target_elt, "auth_port", xml_field="radius_auth_port", default=1812)
        self.check_param_equal(obj, target_elt, "acct_port", xml_field="radius_acct_port", default=1813)
        self.check_param_equal(obj, target_elt, "protocol", xml_field="radius_protocol", default="MSCHAPv2")
        self.check_param_equal(obj, target_elt, "secret", xml_field="radius_secret")
        self.check_param_equal(obj, target_elt, "timeout", xml_field="radius_timeout", default=5)
        self.check_param_equal(obj, target_elt, "nasip_attribute", xml_field="radius_nasip_attribute", default="lan")
        # Stored inverted: an empty element turns the attribute off
        self.assert_not_find_xml_elt(target_elt, "msg_auth")
        if obj.get("msg_auth", not self.msg_auth_disabled_before):
            self.assert_not_find_xml_elt(target_elt, "disable_radius_msg_auth")
        else:
            self.assert_xml_elt_equal(target_elt, "disable_radius_msg_auth", "")

    ##############
    # tests
    #
    def test_authserver_create(self):
        """test creation of a new authserver"""
        obj = dict(name="authserver1", host="radius.example.com", secret="password1")
        command = (
            "create authserver_radius 'authserver1', host='radius.example.com', auth_port='1812', acct_port='1813', protocol='MSCHAPv2', "
            "secret='" + REDACTED + "', timeout='5', nasip_attribute='lan'"
        )
        self.do_module_test(obj, command=command)

    def test_authserver_delete(self):
        """test deletion of a authserver"""
        obj = dict(name="DELRADIUS")
        self.do_module_test(obj, command="delete authserver_radius 'DELRADIUS'", delete=True)

    def test_authserver_update_noop(self):
        """test not updating a authserver"""
        obj = dict(name="DELRADIUS", host="radius.example.com", secret="password1", auth_port=1812)
        self.do_module_test(obj, changed=False)

    def test_authserver_update_host(self):
        """test updating host of a authserver"""
        obj = dict(name="DELRADIUS", radius_timeout=25, host="radius2.blah.com", secret="password2")
        self.do_module_test(obj, command="update authserver_radius 'DELRADIUS' set host='radius2.blah.com', secret='" + REDACTED + "'")

    def configure_shell_auth(self, name, enabled=True):
        self.load_fixtures()
        tree = ET.parse(self.tmp_file)
        webgui = tree.find("system/webgui")
        ET.SubElement(webgui, "authmode").text = name
        if enabled:
            ET.SubElement(webgui, "shellauth")
        tree.write(self.tmp_file)

    def test_refresh_pam_after_saving_selected_server(self):
        self.configure_shell_auth("DELRADIUS")
        params = dict(name="DELRADIUS", host="radius.example.com", secret="new-secret")
        path = "system/authserver[name='DELRADIUS']/radius_secret"

        def check_saved_server(command, debug):
            self.assertEqual(ET.parse(self.tmp_file).findtext(path), params["secret"])
            self.assertIn("require_once('auth.inc');", command)
            self.assertIn("set_pam_auth();", command)
            self.assertNotIn(params["secret"], command)
            self.assertFalse(debug)
            return (0, "", "")

        self.phpshell.side_effect = check_saved_server
        with set_module_args(dict(params, _ansible_check_mode=True)):
            self.changed(True)
        self.phpshell.assert_not_called()
        self.assertEqual(ET.parse(self.tmp_file).findtext(path), "password1")
        with set_module_args(params):
            self.changed(True)
            self.changed(False)
        self.phpshell.assert_called_once()

    def test_skip_pam_for_inactive_server(self):
        for name, enabled in (("DELLDAP", True), ("DELRADIUS", False)):
            with self.subTest(name=name, enabled=enabled):
                self.configure_shell_auth(name, enabled)
                with set_module_args(dict(name="DELRADIUS", host="new.example.com", secret="password1")):
                    self.changed(True)
                self.phpshell.assert_not_called()

    def test_refresh_pam_on_selected_server_delete_and_create(self):
        self.configure_shell_auth("DELRADIUS")
        with set_module_args(dict(name="DELRADIUS", state="absent")):
            self.changed(True)
            self.changed(False)
        self.phpshell.assert_called_once()
        self.phpshell.reset_mock()
        with set_module_args(dict(name="DELRADIUS", host="radius.example.com", secret="password1")):
            self.changed(True)
            self.changed(False)
        self.phpshell.assert_called_once()

    def test_pam_apply_failure(self):
        self.configure_shell_auth("DELRADIUS")
        self.phpshell.return_value = (1, "password1", "password1")
        with set_module_args(dict(name="DELRADIUS", host="new.example.com", secret="new-secret")):
            result = self.failed()
        self.assertTrue(result["changed"])
        self.assertEqual(result["rc"], 1)
        self.assertIn("PAM", result["msg"])
        self.assertNotIn("password1", repr(result))

    def test_authserver_update_fields(self):
        """test updating the other fields of a authserver"""
        obj = dict(
            name="DELRADIUS",
            host="radius.example.com",
            secret="password1",
            auth_port=11812,
            acct_port=11813,
            protocol="PAP",
            timeout=25,
            nasip_attribute="wan",
        )
        command = "update authserver_radius 'DELRADIUS' set auth_port='11812', acct_port='11813', protocol='PAP', timeout='25', nasip_attribute='wan'"
        self.do_module_test(obj, command=command)

    def test_authserver_create_msg_auth_false(self):
        """test creation of a new authserver without the Message-Authenticator attribute"""
        obj = dict(name="authserver1", host="radius.example.com", secret="password1", msg_auth=False)
        command = (
            "create authserver_radius 'authserver1', host='radius.example.com', auth_port='1812', acct_port='1813', protocol='MSCHAPv2', "
            "secret='" + REDACTED + "', timeout='5', nasip_attribute='lan', msg_auth=False"
        )
        self.do_module_test(obj, command=command)

    def test_authserver_create_msg_auth_true(self):
        """test creation of a new authserver with the Message-Authenticator attribute"""
        obj = dict(name="authserver1", host="radius.example.com", secret="password1", msg_auth=True)
        command = (
            "create authserver_radius 'authserver1', host='radius.example.com', auth_port='1812', acct_port='1813', protocol='MSCHAPv2', "
            "secret='" + REDACTED + "', timeout='5', nasip_attribute='lan', msg_auth=True"
        )
        self.do_module_test(obj, command=command)

    def test_authserver_update_msg_auth_false(self):
        """test turning the Message-Authenticator attribute off"""
        obj = dict(name="DELRADIUS", host="radius.example.com", secret="password1", msg_auth=False)
        self.do_module_test(obj, command="update authserver_radius 'DELRADIUS' set msg_auth=False")
        self.phpshell.assert_not_called()

    def test_authserver_update_msg_auth_true(self):
        """test turning the Message-Authenticator attribute on, which removes disable_radius_msg_auth"""
        self.msg_auth_disabled_before = True
        obj = dict(name="DELRADIUS", host="radius.example.com", secret="password1", msg_auth=True)
        self.do_module_test(obj, command="update authserver_radius 'DELRADIUS' set msg_auth=True")
        self.phpshell.assert_not_called()

    def test_authserver_update_msg_auth_true_noop(self):
        """test msg_auth=True when the attribute is already sent"""
        obj = dict(name="DELRADIUS", host="radius.example.com", secret="password1", msg_auth=True)
        self.do_module_test(obj, changed=False)

    def test_authserver_update_msg_auth_false_noop(self):
        """test msg_auth=False when the attribute is already off"""
        self.msg_auth_disabled_before = True
        obj = dict(name="DELRADIUS", host="radius.example.com", secret="password1", msg_auth=False)
        self.do_module_test(obj, changed=False)

    def test_authserver_update_msg_auth_kept(self):
        """test that an update without msg_auth keeps disable_radius_msg_auth"""
        self.msg_auth_disabled_before = True
        obj = dict(name="DELRADIUS", host="radius2.example.com", secret="password1")
        self.do_module_test(obj, command="update authserver_radius 'DELRADIUS' set host='radius2.example.com'")

    def test_authserver_update_msg_auth_with_other_field(self):
        """test that msg_auth is logged after the other changed fields"""
        self.msg_auth_disabled_before = True
        obj = dict(name="DELRADIUS", host="radius.example.com", secret="password1", timeout=10, msg_auth=True)
        self.do_module_test(obj, command="update authserver_radius 'DELRADIUS' set timeout='10', msg_auth=True")

    def test_authserver_diff_hides_secret(self):
        """test that the diff hides the secrets and only shows whether they change"""
        for secret, before in (("password1", REDACTED), ("password2", "(previous value)")):
            with set_module_args(dict(name="DELRADIUS", host="radius.example.com", secret=secret, timeout=25, _ansible_diff=True)):
                result = self.execute_module(changed=True)
            self.assertNotIn("password1", repr(result))
            self.assertEqual(result["diff"]["before"]["radius_secret"], before)
            self.assertEqual(result["diff"]["after"]["radius_secret"], REDACTED)
            self.assertEqual(result["diff"]["after"]["radius_timeout"], "25")

    def test_authserver_delete_diff_hides_secret(self):
        """test that the diff of a deletion hides the secret"""
        with set_module_args(dict(name="DELRADIUS", state="absent", _ansible_diff=True)):
            result = self.execute_module(changed=True)
        self.assertNotIn("password1", repr(result))
        self.assertEqual(result["diff"]["before"]["radius_secret"], REDACTED)

    ##############
    # misc
    #
    def test_create_authserver_invalid_timeout(self):
        """test creation of a new authserver with invalid timeout"""
        obj = dict(name="DELRADIUS", host="radius.example.com", secret="password1", timeout=0)
        self.do_module_test(obj, command="update authserver_radius 'DELRADIUS'", failed=True, msg="timeout 0 must be greater than 1")

    def test_delete_inexistent_authserver(self):
        """test deletion of an inexistent authserver"""
        obj = dict(name="noauthserver")
        self.do_module_test(obj, state="absent", changed=False)
