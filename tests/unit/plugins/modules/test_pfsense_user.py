# Copyright: (c) 2020, Orion Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import pytest
import sys
import xml.etree.ElementTree as ET

if sys.version_info < (2, 7):
    pytestmark = pytest.mark.skip("pfSense Ansible modules require Python >= 2.7")

from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args
from ansible_collections.pfsensible.core.plugins.modules import pfsense_user
from .pfsense_module import TestPFSenseModule

TESTDEL_HASH = "$2b$12$D2jkq4Iut3ODUBN0BCrDk.bV3J5N.MrY5YEnGvTXwxeNBkyxjbbtW"
REDACTED = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"


class TestPFSenseUserModule(TestPFSenseModule):
    module = pfsense_user

    def __init__(self, *args, **kwargs):
        super(TestPFSenseUserModule, self).__init__(*args, **kwargs)
        self.config_file = "pfsense_user_config.xml"
        self.pfmodule = pfsense_user.PFSenseUserModule

    @staticmethod
    def runTest():
        """dummy function needed to instantiate this test module from another in python 2.7"""
        pass

    def get_target_elt(self, obj, absent=False, module_result=None):
        """return target elt from XML"""
        root_elt = self.assert_find_xml_elt(self.xml_result, "system")
        result = root_elt.findall("user[name='{0}']".format(obj["name"]))
        if len(result) == 1:
            return result[0]
        elif len(result) > 1:
            self.fail("Found multiple users for name {0}.".format(obj["name"]))
        else:
            return None

    def check_target_elt(self, obj, target_elt):
        """check XML definition of target elt"""

        self.check_param_equal(obj, target_elt, "name")
        self.check_param_equal(obj, target_elt, "descr")
        self.check_param_equal(obj, target_elt, "scope", default="user")
        self.check_param_equal(obj, target_elt, "uid", default="2001")
        # TODO - need to load groups
        # self.check_param_equal(obj, target_elt, 'groups')
        self.check_param_equal(obj, target_elt, "password", xml_field="bcrypt-hash")
        self.check_list_param_equal_or_not_find(obj, target_elt, "priv")
        self.check_param_equal_or_not_find(obj, target_elt, "authorizedkeys")

    ##############
    # tests
    #
    def test_user_create(self):
        """test creation of a new user"""
        obj = dict(name="user1", descr="User One", password="$2b$12$D2jkq4Iut3ODUBN0BCrDk.bV3J5N.MrY5YEnGvTXwxeNBkyxjbbtW")
        self.do_module_test(obj, command="create user 'user1', descr='User One', uid='2001'")

    def test_user_delete(self):
        """test deletion of a user"""
        obj = dict(name="testdel")
        self.do_module_test(obj, command="delete user 'testdel'", delete=True)

    def test_user_update_noop(self):
        """test not updating a user"""
        obj = dict(name="testdel", descr="Delete Me", uid="2000")
        self.do_module_test(obj, command="delete user 'testdel'", changed=False)

    def test_user_update_descr(self):
        """test updating descr of a user"""
        obj = dict(
            name="testdel", descr="Keep Me", uid="2000", password="$2b$12$D2jkq4Iut3ODUBN0BCrDk.bV3J5N.MrY5YEnGvTXwxeNBkyxjbbtW", priv=["page-dashboard-all"]
        )
        self.do_module_test(obj, command="update user 'testdel' set descr='Keep Me'")

    def test_user_update_diff_hides_password_hash(self):
        """test that the diff hides the password hashes and only shows whether they change"""
        new_hash = "$2y$10$PZnBRWq0TIM8b0ZDmNbqreQYvSGPF5jgOaFZ0hxkvEIQy0Ppw7Lzi"
        for password, before in ((TESTDEL_HASH, REDACTED), (new_hash, "(previous value)")):
            with set_module_args(dict(name="testdel", descr="Keep Me", password=password, _ansible_diff=True)):
                result = self.execute_module(changed=True)
            self.assertNotIn(TESTDEL_HASH, repr(result))
            self.assertEqual(result["diff"]["before"]["bcrypt-hash"], before)
            self.assertEqual(result["diff"]["after"]["bcrypt-hash"], REDACTED)
            self.assertEqual(result["diff"]["after"]["descr"], "Keep Me")

    def test_user_delete_diff_hides_password_hash(self):
        """test that the diff of a deletion hides the password hash"""
        with set_module_args(dict(name="testdel", state="absent", _ansible_diff=True)):
            result = self.execute_module(changed=True)
        self.assertNotIn(TESTDEL_HASH, repr(result))
        self.assertEqual(result["diff"]["before"]["bcrypt-hash"], REDACTED)

    def test_user_diff_hides_ipsec_psk(self):
        """test that the diff of an update and of a deletion hides the IPsec pre-shared key of the user"""
        self.load_fixtures()
        tree = ET.parse(self.tmp_file)
        ET.SubElement(tree.find("system/user[name='testdel']"), "ipsecpsk").text = "user-psk"
        tree.write(self.tmp_file, encoding="utf-8")
        with set_module_args(dict(name="testdel", descr="Keep Me", _ansible_diff=True)):
            result = self.changed(True)
        self.assertNotIn("user-psk", repr(result))
        self.assertEqual(result["diff"]["before"]["ipsecpsk"], REDACTED)
        self.assertEqual(result["diff"]["after"]["ipsecpsk"], REDACTED)
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/user[name='testdel']/ipsecpsk"), "user-psk")
        with set_module_args(dict(name="testdel", state="absent", _ansible_diff=True)):
            result = self.changed(True)
        self.assertNotIn("user-psk", repr(result))
        self.assertEqual(result["diff"]["before"]["ipsecpsk"], REDACTED)

    ##############
    # misc
    #
    def test_create_user_invalid_password(self):
        """test creation of a new user with invalid password"""
        obj = dict(name="user1", descr="User One", password="password")
        self.do_module_test(obj, command="update user 'testdel'", failed=True, msg="Password (password) does not appear to be a bcrypt hash")

    def test_delete_inexistent_user(self):
        """test deletion of an inexistent user"""
        obj = dict(name="nouser")
        self.do_module_test(obj, state="absent", changed=False)
