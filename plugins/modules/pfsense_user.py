#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2019-2024, Orion Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: pfsense_user
version_added: 0.1.0
short_description: Manage pfSense users
description:
  >
    Manage pfSense users
author: Orion Poplawski (@opoplawski)
notes:
options:
  name:
    description: The name of the user.
    required: true
    type: str
  state:
    description: State in which to leave the user.
    default: present
    choices: [ "present", "absent" ]
    type: str
  descr:
    description: Description of the user.
    type: str
  scope:
    description: Scope of the user ('user' is a normal user, use 'system' for 'admin' user). Defaults to `user`.
    choices: [ "user", "system" ]
    type: str
  uid:
    description:
    - UID of the user.
    - Will use next available UID if not specified.
    - When the module creates the user with a UID, or changes the UID of the user, and that UID is equal to or above the next available
      UID, the next available UID moves to that UID plus one, so that System > User Manager does not give the same UID to the next user
      it creates. The next available UID is never lowered, and an existing user whose UID does not change is left as it is.
    type: str
  groups:
    description: Groups of the user.
    type: list
    elements: str
  password:
    description:
    - bcrypt encrypted password of the user.
    - Mutually exclusive with O(plain_password).
    type: str
  plain_password:
    description:
    - Password of the user, in clear. The module hashes it on pfSense, so the playbook does not need to store a hash.
    - When a password hash stored for the user already matches it, as pfSense checks it at login, the password is left unchanged.
    - Otherwise the module stores a new hash and removes the other ones, as System > User Manager does when it saves a password. The hash
      algorithm is the one set in System > User Manager > Settings, bcrypt by default or SHA-512.
    - When the user is the account of the High Availability configuration sync (System > High Availability) and the sync of the admin
      accounts is on, a new password is also stored for the sync, as System > User Manager does. pfSense then uses it after the next
      successful sync.
    - As in the web GUI, the password cannot be the user name.
    - Mutually exclusive with O(password).
    type: str
    version_added: 0.8.0
  priv:
    description:
    - A list of privileges to assign.
    - Allowed values include page-all, user-shell-access.
    type: list
    elements: str
  authorizedkeys:
    description: Authorized SSH Keys of the user. Can be base64 encoded.
    type: str
  disabled:
    description: Disables the user, so that they cannot login.
    default: false
    type: bool
    version_added: 0.7.1
"""

EXAMPLES = r"""
- name: Add operator user
  pfsense_user:
    name: operator
    descr: Operator
    scope: user
    groups: [ 'Operators' ]
    priv: [ 'page-all', 'user-shell-access' ]

- name: Add operator user with a password in clear, hashed on pfSense
  pfsense_user:
    name: operator
    descr: Operator
    plain_password: "{{ operator_password }}"

- name: Remove user
  pfsense_user:
    name: operator
    state: absent
"""

RETURN = r"""

"""

import base64
import json
import re

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.core.plugins.module_utils.module_base import PFSenseModuleBase

USER_ARGUMENT_SPEC = dict(
    name=dict(required=True, type="str"),
    state=dict(type="str", default="present", choices=["present", "absent"]),
    descr=dict(type="str"),
    scope=dict(type="str", choices=["user", "system"]),
    uid=dict(type="str"),
    password=dict(type="str", no_log=True),
    plain_password=dict(type="str", no_log=True),
    groups=dict(type="list", elements="str"),
    priv=dict(type="list", elements="str"),
    authorizedkeys=dict(type="str"),
    disabled=dict(type="bool", default=False),
)

USER_MUTUALLY_EXCLUSIVE = [
    ["password", "plain_password"],
]

USER_CREATE_DEFAULT = dict(
    scope="user",
)

USER_MAP_PARAM = [
    ("password", "bcrypt-hash"),
]

# The password hashes local_user_set_password() writes, and the older ones local_backed() still accepts
USER_HASH_FIELDS = ["bcrypt-hash", "sha512-hash", "md5-hash", "password"]

# The password hashes, and the IPsec pre-shared key of the user, stored in clear
USER_SECRET_FIELDS = USER_HASH_FIELDS + ["ipsecpsk"]

REDACTED = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"
REDACTED_PREVIOUS = "(previous value)"

# Check the password against the stored hashes as local_backed() does at login. When none matches, hash it as
# local_user_set_password() does, with the algorithm of System > User Manager > Settings.
USER_PHP_PLAIN_PASSWORD = """
$input = json_decode(base64_decode('%s'), true);
if (!is_array($input)) {
    echo json_encode(array('error' => true));
    exit;
}
$password = $input['password'];
$user = $input['user'];
$match = false;
if (!empty($user['bcrypt-hash']) && password_verify($password, $user['bcrypt-hash'])) {
    $match = true;
} elseif (!empty($user['sha512-hash']) && hash_equals($user['sha512-hash'], crypt($password, $user['sha512-hash']))) {
    $match = true;
} elseif (!empty($user['password']) && hash_equals($user['password'], crypt($password, $user['password']))) {
    $match = true;
} elseif (!empty($user['md5-hash']) && hash_equals($user['md5-hash'], md5($password))) {
    $match = true;
}
$hash = null;
if (!$match) {
    if ($input['pwhash'] == 'sha512') {
        $salt = substr(bin2hex(random_bytes(16)), 0, 16);
        $hash = crypt($password, '$6$' . $salt . '$');
    } else {
        $hash = password_hash($password, PASSWORD_BCRYPT);
    }
}
echo json_encode(array('match' => $match, 'hash' => $hash));
"""


def parse_groups(self, name, params, obj):
    # Groups are not stored in the user object
    if params[name] is not None:
        self.user_groups = params[name]


def p2o_ssh_pub_key(self, name, params, obj):
    # Allow ssh keys to be clear or base64 encoded. The names of all key types have a hyphen, which is not in the base64 alphabet.
    value = params[name]
    if "-" in value:
        value = base64.b64encode(value.encode()).decode()
    else:
        try:
            base64.b64decode(value)
        except ValueError:
            self.module.fail_json(msg="authorizedkeys must be SSH public keys, clear or base64 encoded.")
    obj[name] = value


def validate_password(self, password):
    if not re.match(r"\$2[aby]\$", str(password)):
        raise ValueError("Password (%s) does not appear to be a bcrypt hash" % (password))


def validate_plain_password(self, password):
    # The value is never part of the message
    if not password:
        raise ValueError("plain_password must not be empty.")
    # What validate_password() checks when System > User Manager saves a password
    if password == self.params["name"]:
        raise ValueError("The password cannot be identical to the username.")


USER_ARG_ROUTE = dict(
    authorizedkeys=dict(parse=p2o_ssh_pub_key),
    groups=dict(parse=parse_groups),
    password=dict(validate=validate_password),
    plain_password=dict(validate=validate_plain_password),
)

USER_PHP_COMMAND_PREFIX = """
require_once('auth.inc');
$groupindex = index_groups();
$group_config = config_get_path('system/group');
"""

USER_PHP_COMMAND_SET = (
    USER_PHP_COMMAND_PREFIX
    + """
$userent = config_get_path('system/user')[{idx}];
local_user_set($userent);
foreach ({mod_groups} as $groupname) {{
    $group = $group_config[$groupindex[$groupname]];
    local_group_set($group);
}}
if (is_dir("/etc/inc/privhooks")) {{
    run_plugins("/etc/inc/privhooks");
}}
"""
)

# This runs after we remove the group from the config so we can't use $config
USER_PHP_COMMAND_DEL = (
    USER_PHP_COMMAND_PREFIX
    + """
$userent['name'] = '{name}';
$userent['uid'] = {uid};
foreach ({mod_groups} as $groupname) {{
    $group = $group_config[$groupindex[$groupname]];
    local_group_set($group);
}}
local_user_del($userent);
"""
)


class PFSenseUserModule(PFSenseModuleBase):
    """module managing pfsense users"""

    ##############################
    # unit tests
    #
    # Must be class method for unit test usage
    @staticmethod
    def get_argument_spec():
        """return argument spec"""
        return USER_ARGUMENT_SPEC

    def __init__(self, module, pfsense=None):
        super(PFSenseUserModule, self).__init__(
            module,
            pfsense,
            root="system",
            node="user",
            key="name",
            arg_route=USER_ARG_ROUTE,
            map_param=USER_MAP_PARAM,
            create_default=USER_CREATE_DEFAULT,
            non_xml_params=("plain_password",),
        )
        self.groups = self.root_elt.findall("group")
        self.user_groups = None
        self.mod_groups = []
        self.new_hash_field = None

    ##############################
    # XML processing
    #
    def _find_group_elt(self, name):
        return self.pfsense.find_elt("group", name, search_field="name", root_elt=self.root_elt)

    def _find_group_names_for_uid(self, uid):
        groups = []
        for group_elt in self.pfsense.find_elt("group", uid, search_field="member", root_elt=self.root_elt, multiple_ok=True):
            groups.append(group_elt.find("name").text)
        return groups

    def _nextuid(self):
        nextuid_elt = self.root_elt.find("nextuid")
        nextuid = nextuid_elt.text
        nextuid_elt.text = str(int(nextuid) + 1)
        return nextuid

    def _keep_nextuid_above(self, uid):
        """keep nextuid above a uid given to the module, as System > User Manager gives nextuid to the next user it creates"""
        nextuid_elt = self.root_elt.find("nextuid")
        if nextuid_elt is not None and uid.isdecimal() and str(nextuid_elt.text).isdecimal() and int(uid) >= int(nextuid_elt.text):
            nextuid_elt.text = str(int(uid) + 1)

    def _format_diff_priv(self, priv):
        if isinstance(priv, str):
            return [priv]
        else:
            return priv

    def _set_plain_password(self):
        """hash plain_password into obj, unless a hash stored for the user already matches it"""
        password = self.params.get("plain_password")
        if password is None:
            return

        # local_user_set_password() uses bcrypt for any other value
        if self.root_elt.findtext("webgui/pwhash") == "sha512":
            pwhash, field = "sha512", "sha512-hash"
        else:
            pwhash, field = "bcrypt", "bcrypt-hash"

        stored = dict((name, self.target_elt.findtext(name) or "") for name in USER_HASH_FIELDS)
        data = base64.b64encode(json.dumps(dict(password=password, user=stored, pwhash=pwhash)).encode()).decode()
        # php() returns its code when the output is not JSON: let Ansible hide the encoded password there too
        self.module.no_log_values.add(data)
        result = self.pfsense.php(USER_PHP_PLAIN_PASSWORD % data)
        if not isinstance(result, dict) or not isinstance(result.get("match"), bool) or not (result["match"] or result.get("hash")):
            self.module.fail_json(msg="Unable to check the password of the user with pfSense.")
        if result["match"]:
            return

        self.module.no_log_values.add(result["hash"])
        self.obj[field] = result["hash"]
        self.new_hash_field = field

        # What local_user_set_password() does for the account of the High Availability sync. rc.filter_synchronize uses the
        # new password once a sync has pushed the user to the peer.
        hasync_elt = self.pfsense.root.find("hasync")
        if hasync_elt is not None and hasync_elt.findtext("username") == self.obj["name"] and hasync_elt.findtext("adminsync") == "on":
            self.pfsense.get_element("new_password", root_elt=hasync_elt, create_node=True).text = password

    def _remove_other_hashes(self):
        """remove the hashes that the new one replaces, as local_user_set_password() does"""
        changed = False
        if self.new_hash_field is not None:
            for field in USER_HASH_FIELDS:
                if field != self.new_hash_field and self.pfsense.remove_deleted_param_from_elt(self.target_elt, field, self.obj):
                    changed = True
        return changed

    def _copy_and_add_target(self):
        """populate the XML target_elt"""
        self._set_plain_password()
        obj = self.obj
        if "bcrypt-hash" not in obj and "sha512-hash" not in obj:
            self.module.fail_json(msg="Password is required when adding a user")
        if "uid" not in obj:
            obj["uid"] = self._nextuid()
        else:
            self._keep_nextuid_above(obj["uid"])

        self.diff["after"] = obj
        self.pfsense.copy_dict_to_element(self.obj, self.target_elt)
        self._update_groups()
        self.root_elt.insert(self._find_last_element_index(), self.target_elt)
        # Reset users list
        self.elements = self.root_elt.findall(self.node)

    def _copy_and_update_target(self):
        """update the XML target_elt"""
        self._set_plain_password()
        before = self.pfsense.element_to_dict(self.target_elt)
        self.diff["before"] = before
        if "priv" in before:
            before["priv"] = self._format_diff_priv(before["priv"])
        changed = self.pfsense.copy_dict_to_element(self.obj, self.target_elt)
        if self._remove_other_hashes():
            changed = True
        self.diff["after"] = self.pfsense.element_to_dict(self.target_elt)
        if "priv" in self.diff["after"]:
            self.diff["after"]["priv"] = self._format_diff_priv(self.diff["after"]["priv"])
        if self._remove_deleted_disabled_param():
            changed = True
        if self._update_groups():
            changed = True
        if "uid" in self.obj and self.obj["uid"] != before.get("uid"):
            self._keep_nextuid_above(self.obj["uid"])

        return (before, changed)

    def _update_groups(self):
        user = self.obj
        changed = False

        # Only modify group membership is groups was specified
        if self.user_groups is not None:
            # Handle group member element - need uid set or retrieved above
            uid = self.target_elt.find("uid").text
            # Get current group membership
            self.diff["before"]["groups"] = self._find_group_names_for_uid(uid)

            # Add user to groups if needed
            for group in self.user_groups:
                group_elt = self._find_group_elt(group)
                if group_elt is None:
                    self.module.fail_json(msg="Group (%s) does not exist" % group)
                if len(group_elt.findall("[member='{0}']".format(uid))) == 0:
                    changed = True
                    self.mod_groups.append(group)
                    group_elt.append(self.pfsense.new_element("member", uid))

            # Remove user from groups if needed
            for group in self.diff["before"]["groups"]:
                if group not in self.user_groups:
                    group_elt = self._find_group_elt(group)
                    if group_elt is None:
                        self.module.fail_json(msg="Group (%s) does not exist" % group)
                    for member_elt in group_elt.findall("member"):
                        if member_elt.text == uid:
                            changed = True
                            self.mod_groups.append(group)
                            group_elt.remove(member_elt)
                            break

            # Groups are not stored in the user element
            self.diff["after"]["groups"] = self.user_groups

        # Decode keys for diff
        for k in self.diff:
            if "authorizedkeys" in self.diff[k]:
                self.diff[k]["authorizedkeys"] = base64.b64decode(self.diff[k]["authorizedkeys"])

        return changed

    def _remove_deleted_disabled_param(self):
        """Remove disabled param if user is re-enabled"""
        changed = False

        if self.pfsense.remove_deleted_param_from_elt(self.target_elt, "disabled", self.obj):
            changed = True

        return changed

    ##############################
    # run
    #
    def _update(self):
        if self.params["state"] == "present":
            return self.pfsense.phpshell(USER_PHP_COMMAND_SET.format(idx=self._find_this_element_index(), mod_groups=self.mod_groups))
        else:
            return self.pfsense.phpshell(USER_PHP_COMMAND_DEL.format(name=self.obj["name"], uid=self.obj["uid"], mod_groups=self.mod_groups))

    def _pre_remove_target_elt(self):
        self.diff["after"] = {}
        if self.target_elt is not None:
            self.diff["before"] = self.pfsense.element_to_dict(self.target_elt)
            # Store uid for _update()
            self.obj["uid"] = self.target_elt.find("uid").text

            # Get current group membership
            self.diff["before"]["groups"] = self._find_group_names_for_uid(self.obj["uid"])

            # Remove user from groups if needed
            for group in self.diff["before"]["groups"]:
                group_elt = self._find_group_elt(group)
                if group_elt is None:
                    self.module.fail_json(msg="Group (%s) does not exist" % group)
                for member_elt in group_elt.findall("member"):
                    if member_elt.text == self.obj["uid"]:
                        self.mod_groups.append(group)
                        group_elt.remove(member_elt)
                        break

    def _run_post(self):
        # The diff holds the stored user. Ansible only hides the hash given to this task: hide the stored secrets too, and
        # give the previous hash another placeholder so that the diff still shows a change
        before, after = dict(self.diff["before"]), dict(self.diff["after"])
        for field in USER_SECRET_FIELDS:
            if before.get(field):
                before[field] = REDACTED_PREVIOUS if after.get(field) and after[field] != before[field] else REDACTED
            if after.get(field):
                after[field] = REDACTED
        self.diff["before"], self.diff["after"] = before, after


def main():
    module = AnsibleModule(argument_spec=USER_ARGUMENT_SPEC, mutually_exclusive=USER_MUTUALLY_EXCLUSIVE, supports_check_mode=True)

    pfmodule = PFSenseUserModule(module)
    # Pass params for testing framework
    pfmodule.run(module.params)
    pfmodule.commit_changes()


if __name__ == "__main__":
    main()
