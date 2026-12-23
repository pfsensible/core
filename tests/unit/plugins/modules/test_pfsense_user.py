# Copyright: (c) 2020, Orion Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import base64
import json
import re
import xml.etree.ElementTree as ET

from ansible.module_utils.basic import AnsibleModule
from ansible.module_utils.common.parameters import remove_values
from ansible_collections.community.internal_test_tools.tests.unit.compat.mock import patch
from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args
from ansible_collections.pfsensible.core.plugins.module_utils.pfsense import PFSenseModule
from ansible_collections.pfsensible.core.plugins.modules import pfsense_user
from .pfsense_module import TestPFSenseModule

TESTDEL_HASH = "$2b$12$D2jkq4Iut3ODUBN0BCrDk.bV3J5N.MrY5YEnGvTXwxeNBkyxjbbtW"
REDACTED = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"

# The setUp of the tests replaces php(): keep the real one for the test of its failure
REAL_PHP = PFSenseModule.php

PLAIN_PASSWORD = "Cl3ar 'pass\" \\word"
NEW_BCRYPT_HASH = "$2y$10$Fk6UQGdBI8ZwT6yFzY0Kd.1pS8a0z4D1dQnF0ZrSxQ3Yd3lWm2xGa"
NEW_SHA512_HASH = "$6$0123456789abcdef$Hm5I3m2eJq0L6m1Xg7m8k1lV0u6S0b2Qx9yUe3n4K7c1p5r8t2w6z0aYdFgHjKlMnBvCxZqWsEdRfTgYhUjIkO"
OLD_SHA512_HASH = "$6$fedcba9876543210$Zq0L6m1Xg7m8k1lV0u6S0b2Qx9yUe3n4K7c1p5r8t2w6z0aYdFgHjKlMnBvCxZqWsEdRfTgYhUjIkOHm5I3m2eJ"
OLD_MD5_HASH = "5f4dcc3b5aa765d61d8327deb882cf99"
OLD_CRYPT_HASH = "$1$abcdefgh$9U2bVxtM6yH3sJ0kP1qLr."


class TestPFSenseUserModule(TestPFSenseModule):
    module = pfsense_user

    def __init__(self, *args, **kwargs):
        super(TestPFSenseUserModule, self).__init__(*args, **kwargs)
        self.config_file = "pfsense_user_config.xml"
        self.pfmodule = pfsense_user.PFSenseUserModule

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

    def do_authorizedkeys_test(self, value, key):
        """test that the ssh key is stored base64 encoded"""
        with set_module_args(dict(name="testdel", authorizedkeys=value)):
            self.execute_module(changed=True)
        self.load_xml_result()
        stored = self.get_target_elt(dict(name="testdel")).findtext("authorizedkeys")
        self.assertEqual(base64.b64decode(stored, validate=True).decode(), key)

    def test_user_authorizedkeys_ed25519(self):
        """test setting a clear Ed25519 key"""
        key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ me@pc"
        self.do_authorizedkeys_test(key, key)

    def test_user_authorizedkeys_ecdsa(self):
        """test setting a clear ECDSA key"""
        key = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTY= admin@laptop"
        self.do_authorizedkeys_test(key, key)

    def test_user_authorizedkeys_encoded(self):
        """test setting a base64 encoded key"""
        key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ me@pc"
        self.do_authorizedkeys_test(base64.b64encode(key.encode()).decode(), key)

    def test_user_authorizedkeys_invalid(self):
        """test that a value that is neither a clear nor an encoded key is refused"""
        with set_module_args(dict(name="testdel", authorizedkeys="abcde")):
            self.execute_module(failed=True, msg="authorizedkeys must be SSH public keys, clear or base64 encoded.")

    ##############
    # plain_password
    #
    def fake_plain_password_php(self, match_hash=None, new_hash=NEW_BCRYPT_HASH):
        """fake the PHP check of plain_password: a stored hash equal to match_hash matches, otherwise PHP returns new_hash"""
        self.php_inputs = []

        def php(command):
            self.assertNotIn(PLAIN_PASSWORD, command)
            encoded = re.search(r"base64_decode\('([^']*)'\)", command).group(1)
            data = json.loads(base64.b64decode(encoded))
            self.php_inputs.append(data)
            match = match_hash is not None and match_hash in data["user"].values()
            return dict(match=match, hash=None if match else new_hash)

        self.php.side_effect = php

    def edit_config(self, users=None, hasync=None, pwhash=None):
        """load the fixture, then add fields to its users, a hasync section and the hash algorithm"""
        self.load_fixtures()
        tree = ET.parse(self.tmp_file)
        for name, fields in (users or {}).items():
            user_elt = tree.find("system/user[name='{0}']".format(name))
            for field, value in fields.items():
                if value is None:
                    user_elt.remove(user_elt.find(field))
                else:
                    ET.SubElement(user_elt, field).text = value
        if hasync is not None:
            hasync_elt = ET.SubElement(tree.getroot(), "hasync")
            for field, value in hasync.items():
                ET.SubElement(hasync_elt, field).text = value
        if pwhash is not None:
            ET.SubElement(tree.find("system/webgui"), "pwhash").text = pwhash
        tree.write(self.tmp_file, encoding="utf-8")

    def assert_secrets_hidden(self, result, *secrets):
        """check that the clear password and the hashes are in no key or value of the result"""

        def texts(value):
            if isinstance(value, dict):
                for key, item in value.items():
                    yield str(key)
                    yield from texts(item)
            elif isinstance(value, (list, tuple, set)):
                for item in value:
                    yield from texts(item)
            else:
                yield str(value)

        for text in texts(result):
            for secret in (PLAIN_PASSWORD, NEW_BCRYPT_HASH, NEW_SHA512_HASH) + secrets:
                self.assertNotIn(secret, text)

    def test_user_create_plain_password(self):
        """test creation of a user with plain_password and no password"""
        self.fake_plain_password_php()
        obj = dict(name="user1", descr="User One", plain_password=PLAIN_PASSWORD)
        with set_module_args(self.args_from_var(obj, _ansible_diff=True)):
            result = self.execute_module(changed=True)
        self.assertEqual(result["commands"], ["create user 'user1', descr='User One', uid='2001'"])
        self.assertEqual(self.php_inputs, [dict(password=PLAIN_PASSWORD, user=dict.fromkeys(pfsense_user.USER_HASH_FIELDS, ""), pwhash="bcrypt")])
        user_elt = ET.parse(self.tmp_file).find("system/user[name='user1']")
        self.assertEqual(user_elt.findtext("bcrypt-hash"), NEW_BCRYPT_HASH)
        self.assertEqual(user_elt.findtext("uid"), "2001")
        self.assertIsNone(user_elt.find("plain_password"))
        self.assertEqual(result["diff"]["after"]["bcrypt-hash"], REDACTED)
        self.assert_secrets_hidden(result)

    def test_user_plain_password_unchanged(self):
        """test that a stored hash that matches plain_password is kept, whichever hash pfSense accepts at login it is"""
        for field, stored_hash in (("bcrypt-hash", TESTDEL_HASH), ("sha512-hash", OLD_SHA512_HASH), ("password", OLD_CRYPT_HASH), ("md5-hash", OLD_MD5_HASH)):
            users = dict(testdel={"bcrypt-hash": None, field: stored_hash}) if field != "bcrypt-hash" else None
            self.edit_config(users=users, hasync=dict(username="testdel", adminsync="on"))
            self.fake_plain_password_php(match_hash=stored_hash)
            with set_module_args(dict(name="testdel", plain_password=PLAIN_PASSWORD, _ansible_diff=True)):
                result = self.changed(False)
            self.assertEqual(result["commands"], [])
            self.assertEqual(self.php_inputs[0]["user"][field], stored_hash)
            self.assertFalse(self.load_xml_result())
            self.phpshell.assert_not_called()
            self.assert_secrets_hidden(result, stored_hash)

    def test_user_plain_password_changed(self):
        """test that plain_password replaces the stored hashes when none matches"""
        users = dict(testdel={"sha512-hash": OLD_SHA512_HASH, "md5-hash": OLD_MD5_HASH, "password": OLD_CRYPT_HASH})
        self.edit_config(users=users)
        self.fake_plain_password_php()
        with set_module_args(dict(name="testdel", descr="Keep Me", plain_password=PLAIN_PASSWORD, _ansible_diff=True)):
            result = self.changed(True)
        self.assertEqual(
            self.php_inputs[0]["user"], {"bcrypt-hash": TESTDEL_HASH, "sha512-hash": OLD_SHA512_HASH, "md5-hash": OLD_MD5_HASH, "password": OLD_CRYPT_HASH}
        )
        self.assertEqual(self.php_inputs[0]["pwhash"], "bcrypt")
        user_elt = ET.parse(self.tmp_file).find("system/user[name='testdel']")
        self.assertEqual(user_elt.findtext("bcrypt-hash"), NEW_BCRYPT_HASH)
        for field in ("sha512-hash", "md5-hash", "password", "plain_password"):
            self.assertIsNone(user_elt.find(field))
        self.assertEqual(user_elt.findtext("descr"), "Keep Me")
        # The hash fields and their removal show in the diff, not their values
        self.assertEqual(result["diff"]["before"]["bcrypt-hash"], "(previous value)")
        self.assertEqual(result["diff"]["after"]["bcrypt-hash"], REDACTED)
        for field in ("sha512-hash", "md5-hash", "password"):
            self.assertEqual(result["diff"]["before"][field], REDACTED)
            self.assertNotIn(field, result["diff"]["after"])
        self.assertEqual(result["commands"], ["update user 'testdel' set descr='Keep Me', password=none"])
        self.assert_secrets_hidden(result, TESTDEL_HASH, OLD_SHA512_HASH, OLD_MD5_HASH, OLD_CRYPT_HASH)
        self.assertIsNone(ET.parse(self.tmp_file).find("hasync"))

        # Run again: the new hash now matches
        self.fake_plain_password_php(match_hash=NEW_BCRYPT_HASH)
        with set_module_args(dict(name="testdel", descr="Keep Me", plain_password=PLAIN_PASSWORD)):
            self.assertEqual(self.changed(False)["commands"], [])

    def test_user_plain_password_sha512(self):
        """test that plain_password follows the hash algorithm of System > User Manager > Settings"""
        self.edit_config(pwhash="sha512")
        self.fake_plain_password_php(new_hash=NEW_SHA512_HASH)
        with set_module_args(dict(name="testdel", plain_password=PLAIN_PASSWORD, _ansible_diff=True)):
            result = self.changed(True)
        self.assertEqual(self.php_inputs[0]["pwhash"], "sha512")
        user_elt = ET.parse(self.tmp_file).find("system/user[name='testdel']")
        self.assertEqual(user_elt.findtext("sha512-hash"), NEW_SHA512_HASH)
        self.assertIsNone(user_elt.find("bcrypt-hash"))
        self.assertEqual(result["diff"]["before"]["bcrypt-hash"], REDACTED)
        self.assertEqual(result["diff"]["after"]["sha512-hash"], REDACTED)
        self.assert_secrets_hidden(result, TESTDEL_HASH)

        # A value local_user_set_password() does not know means bcrypt, and a new user gets a SHA-512 hash
        for pwhash, new_hash, field in (("md5", NEW_BCRYPT_HASH, "bcrypt-hash"), ("sha512", NEW_SHA512_HASH, "sha512-hash")):
            self.edit_config(pwhash=pwhash)
            self.fake_plain_password_php(new_hash=new_hash)
            with set_module_args(dict(name="user1", plain_password=PLAIN_PASSWORD)):
                self.changed(True)
            self.assertEqual(ET.parse(self.tmp_file).findtext("system/user[name='user1']/" + field), new_hash)

    def test_user_plain_password_check_mode(self):
        """test that check mode reports the change of plain_password without writing anything"""
        self.edit_config(hasync=dict(username="testdel", adminsync="on"))
        with open(self.tmp_file) as config:
            before = config.read()
        for name in ("testdel", "user1"):
            self.fake_plain_password_php()
            with set_module_args(dict(name=name, plain_password=PLAIN_PASSWORD, _ansible_check_mode=True, _ansible_diff=True)):
                result = self.changed(True)
            self.assert_secrets_hidden(result, TESTDEL_HASH)
            self.assertEqual(len(self.php_inputs), 1)
        with open(self.tmp_file) as config:
            self.assertEqual(config.read(), before)
        self.assertFalse(self.load_xml_result())
        self.phpshell.assert_not_called()

    def test_user_plain_password_and_password(self):
        """test that plain_password and password are mutually exclusive"""
        self.fake_plain_password_php()
        with set_module_args(dict(name="testdel", password=TESTDEL_HASH, plain_password=PLAIN_PASSWORD)):
            result = self.execute_module(failed=True, msg="parameters are mutually exclusive: password|plain_password")
        self.assertEqual(self.php_inputs, [])
        self.assert_secrets_hidden(result)

    def test_user_plain_password_invalid(self):
        """test the plain_password values the web GUI refuses"""
        self.fake_plain_password_php()
        for password, msg in (("", "plain_password must not be empty."), ("testdel", "The password cannot be identical to the username.")):
            with set_module_args(dict(name="testdel", plain_password=password)):
                self.execute_module(failed=True, msg=msg)
        self.assertEqual(self.php_inputs, [])
        self.assertFalse(self.load_xml_result())

    def test_user_plain_password_hasync(self):
        """test that a new password of the HA sync user with the admin sync on is stored for the sync, as the page does"""
        hasync = dict(username="testdel", adminsync="on", password="old-sync-password")
        self.edit_config(hasync=hasync)
        self.fake_plain_password_php()
        with set_module_args(dict(name="testdel", plain_password=PLAIN_PASSWORD, _ansible_diff=True)):
            result = self.changed(True)
        hasync_elt = ET.parse(self.tmp_file).find("hasync")
        self.assertEqual(hasync_elt.findtext("new_password"), PLAIN_PASSWORD)
        self.assertEqual(hasync_elt.findtext("password"), "old-sync-password")
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/user[name='testdel']/bcrypt-hash"), NEW_BCRYPT_HASH)
        self.assert_secrets_hidden(result, TESTDEL_HASH, "old-sync-password")

        # A new user that is the HA sync user gets it too, as the page calls local_user_set_password() on creation
        self.edit_config(hasync=dict(hasync, username="user1"))
        self.fake_plain_password_php()
        with set_module_args(dict(name="user1", plain_password=PLAIN_PASSWORD)):
            self.assert_secrets_hidden(self.changed(True))
        self.assertEqual(ET.parse(self.tmp_file).findtext("hasync/new_password"), PLAIN_PASSWORD)

    def test_user_plain_password_hasync_not_stored(self):
        """test that the password is not stored for the sync when the admin sync is off, for another user, or when it does not change"""
        for hasync, match_hash in (
            (dict(username="testdel"), None),
            (dict(username="testdel", adminsync=""), None),
            (dict(username="admin", adminsync="on"), None),
            (dict(username="testdel", adminsync="on"), TESTDEL_HASH),
        ):
            self.edit_config(hasync=hasync)
            self.fake_plain_password_php(match_hash=match_hash)
            with set_module_args(dict(name="testdel", plain_password=PLAIN_PASSWORD)):
                self.changed(match_hash is None)
            self.assertIsNone(ET.parse(self.tmp_file).find("hasync/new_password"))

    def test_user_plain_password_php_failure(self):
        """test that the encoded password is hidden when php() fails with its code, and an unexpected PHP result"""
        modules = []

        # A plain function, so that the module comes as its first argument
        def run_command(module, args, data=None, **kwargs):
            modules.append(module)
            return (0, "PHP Warning: something went wrong\n", "")

        self.load_fixtures()
        with patch.object(PFSenseModule, "php", REAL_PHP), patch.object(AnsibleModule, "run_command", new=run_command):
            with set_module_args(dict(name="testdel", plain_password=PLAIN_PASSWORD)):
                result = self.failed()
        self.assertEqual(len(modules), 1)
        self.assertNotIn(PLAIN_PASSWORD, result["cmd"])
        # What Ansible returns: it hides the no_log values of the module
        masked = remove_values(result, modules[0].no_log_values)
        self.assert_secrets_hidden(masked)
        self.assertNotIn(re.search(r"base64_decode\('([^']*)'\)", result["cmd"]).group(1), repr(masked))
        self.assertFalse(self.load_xml_result())

        for answer in (["vmx0"], dict(match=False, hash=None), dict(match="no", hash=NEW_BCRYPT_HASH)):
            self.php.side_effect = None
            self.php.return_value = answer
            with set_module_args(dict(name="testdel", plain_password=PLAIN_PASSWORD)):
                self.execute_module(failed=True, msg="Unable to check the password of the user with pfSense.")
        self.assertFalse(self.load_xml_result())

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

    ##############
    # nextuid
    #
    def assert_nextuid(self, nextuid):
        """check system/nextuid in the written config"""
        self.assert_xml_elt_equal(self.xml_result, "system/nextuid", nextuid)

    def test_user_create_uid_above_nextuid(self):
        """test that creating a user with a uid above nextuid moves nextuid past it"""
        obj = dict(name="user1", descr="User One", uid="2005", password=TESTDEL_HASH)
        self.do_module_test(obj, command="create user 'user1', descr='User One', uid='2005'")
        self.assert_nextuid("2006")

    def test_user_create_uid_equal_to_nextuid(self):
        """test that creating a user with a uid equal to nextuid moves nextuid past it"""
        obj = dict(name="user1", descr="User One", uid="2001", password=TESTDEL_HASH)
        self.do_module_test(obj, command="create user 'user1', descr='User One', uid='2001'")
        self.assert_nextuid("2002")

    def test_user_create_uid_below_nextuid(self):
        """test that creating a user with a uid below nextuid leaves nextuid unchanged, compared as numbers ("900" > "2001" as text)"""
        obj = dict(name="user1", descr="User One", uid="900", password=TESTDEL_HASH)
        self.do_module_test(obj, command="create user 'user1', descr='User One', uid='900'")
        self.assert_nextuid("2001")

    def test_user_create_uid_with_more_digits_than_nextuid(self):
        """test that a uid with more digits than nextuid moves it, compared as numbers ("10000" < "2001" as text)"""
        obj = dict(name="user1", descr="User One", uid="10000", password=TESTDEL_HASH)
        self.do_module_test(obj, command="create user 'user1', descr='User One', uid='10000'")
        self.assert_nextuid("10001")

    def test_user_create_uid_not_a_number(self):
        """test that a uid that is not a number leaves nextuid unchanged"""
        obj = dict(name="user1", descr="User One", uid="abc", password=TESTDEL_HASH)
        self.do_module_test(obj, command="create user 'user1', descr='User One', uid='abc'")
        self.assert_nextuid("2001")

    def set_nextuid(self, nextuid):
        """load the fixture, then set system/nextuid to the text given, or remove it with None"""
        self.load_fixtures()
        tree = ET.parse(self.tmp_file)
        system = tree.find("system")
        if nextuid is None:
            system.remove(system.find("nextuid"))
        else:
            system.find("nextuid").text = nextuid
        tree.write(self.tmp_file, encoding="utf-8")

    def test_user_create_uid_with_nextuid_not_a_number(self):
        """test that a nextuid that is not a number is left unchanged"""
        self.set_nextuid("x")
        with set_module_args(dict(name="user1", descr="User One", uid="2005", password=TESTDEL_HASH)):
            self.changed(True)
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/nextuid"), "x")

    def test_user_create_uid_without_nextuid(self):
        """test that a config without nextuid gets none when a user is created with a uid"""
        self.set_nextuid(None)
        with set_module_args(dict(name="user1", descr="User One", uid="2005", password=TESTDEL_HASH)):
            self.changed(True)
        self.assertIsNone(ET.parse(self.tmp_file).find("system/nextuid"))

    def test_user_update_without_uid_change_leaves_nextuid(self):
        """test that an update that keeps the uid leaves nextuid unchanged, even when the uid is above it"""
        self.set_nextuid("1000")
        with set_module_args(dict(name="testdel", descr="Keep Me", uid="2000")):
            self.changed(True)
        self.assertEqual(ET.parse(self.tmp_file).findtext("system/nextuid"), "1000")

    def test_user_create_without_uid_takes_nextuid(self):
        """test that creating a user without uid still takes nextuid and increments it"""
        obj = dict(name="user1", descr="User One", password=TESTDEL_HASH)
        self.do_module_test(obj, command="create user 'user1', descr='User One', uid='2001'")
        self.assert_nextuid("2002")

    def test_user_update_uid_above_nextuid(self):
        """test that changing the uid of a user to a value above nextuid moves nextuid past it"""
        obj = dict(name="testdel", descr="Delete Me", uid="2010", password=TESTDEL_HASH, priv=["page-dashboard-all"])
        self.do_module_test(obj, command="update user 'testdel' set uid='2010'")
        self.assert_nextuid("2011")

    def test_user_create_uid_above_nextuid_check_mode(self):
        """test that check mode reports the creation and writes neither the user nor nextuid"""
        with set_module_args(dict(name="user1", descr="User One", uid="2005", password=TESTDEL_HASH, _ansible_check_mode=True)):
            result = self.execute_module(changed=True, commands=["create user 'user1', descr='User One', uid='2005'"])
        self.assertEqual(result["diff"]["after"]["uid"], "2005")
        self.assertFalse(self.load_xml_result())
        config = ET.parse(self.tmp_file)
        self.assertIsNone(config.find("system/user[name='user1']"))
        self.assertEqual(config.findtext("system/nextuid"), "2001")
