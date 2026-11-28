#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Romain Tiennot
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: pfsense_hasync

short_description: Manage the high availability sync settings

version_added: "0.8.0"

description:
  - Manage System > High Availability, the state synchronization (pfsync) and the configuration synchronization (XMLRPC sync) of
    a pfSense HA pair.
  - Omitted options preserve existing settings.
  - The state synchronization is reconfigured only when O(pfsyncenabled), O(pfsyncinterface) or O(pfsyncpeerip) change, and the
    firewall rules are reloaded only when O(pfhostid) changes. The page reconfigures the state synchronization on every save, which
    also turns CARP back on when it was temporarily disabled.
  - The configuration sync reads its settings each time it runs, so a change to them needs no apply.

notes:
  - These settings are not synchronized, so set them on each node. The configuration sync goes from the primary to the secondary
    only. As the page says, do not set O(synchronizetoip), O(username) and O(password) on the secondary.
  - With O(adminsync), each configuration sync also turns O(adminsync) on in the secondary.
  - This module writes C(config.xml) directly, so it does not start a configuration sync. M(pfsensible.core.pfsense_rewrite_config)
    starts one, for example in a handler.

options:
  pfsyncenabled:
    description:
      - Synchronize the states with pfsync. Enable it on all the members of a failover group.
    type: bool
  pfsyncinterface:
    description:
      - Interface pfsync uses, by its internal name or its description, or V(lo0) for the loopback. A dedicated interface works best.
      - It must be an enabled interface, as the page only lists those.
    type: str
  pfhostid:
    description:
      - Custom pf host ID, carried in the state data to show which node created a state. A non-zero hexadecimal string of 8 characters
        or less, for example V(1) or V(ff01). Each node needs a different ID.
      - It is stored in lower case. An empty string clears it. pfSense then uses the last 8 characters of the system unique ID.
    type: str
  pfsyncpeerip:
    description:
      - IPv4 address pfsync sends the states to. An empty string uses directed multicast, the default.
    type: str
  synchronizetoip:
    description:
      - IP address, IPv4 or IPv6, of the firewall the configuration is synchronized to. An empty string turns the configuration sync off.
      - The sync uses the protocol and the port of the webGUI of this firewall.
    type: str
  username:
    description:
      - User of the webGUI of the peer the configuration sync logs in as. pfSense uses C(admin) when it is empty.
      - The user needs the C(system-xmlrpc-ha-sync) privilege (System - HA node sync), unless it is C(admin).
    type: str
  password:
    description:
      - Password of O(username) on the peer. As the page does, pfSense stores it in clear in C(config.xml).
      - A pending switch to another password, set by the user manager or by O(password_after_sync), is cancelled.
      - The diff and the commands show a placeholder instead of the password.
    type: str
  password_after_sync:
    description:
      - Keep the current password until the next successful configuration sync, which then switches to O(password). pfSense does the
        same when the password of the sync user changes in the user manager with O(adminsync).
      - Use it to rotate the password of a user that the configuration sync copies to the peer. Change the password of the user
        first (M(pfsensible.core.pfsense_user)). The next sync logs in with the current password and copies the new password of the
        user, and the later syncs log in with the new one.
      - It applies when O(password) changes, a password is stored, and O(username) does not change. Otherwise O(password) is stored
        at once.
      - It requires O(synchronizetoip), O(synchronizeusers), and O(username) among the users of this firewall. For a user below uid
        2000, such as C(admin), it also requires O(adminsync), since the sync does not copy those users without it.
    type: bool
    default: false
  adminsync:
    description:
      - Synchronize the users below uid 2000, such as C(admin), and update O(password) when the password of O(username) changes in the
        user manager.
    type: bool
  synchronizeusers:
    description: Synchronize the users and the groups.
    type: bool
  synchronizeauthservers:
    description: Synchronize the authentication servers, such as LDAP or RADIUS.
    type: bool
  synchronizecerts:
    description: Synchronize the certificate authorities, the certificates and the certificate revocation lists.
    type: bool
  synchronizerules:
    description: Synchronize the firewall rules, with the schedules.
    type: bool
  synchronizeschedules:
    description: Synchronize the firewall schedules.
    type: bool
  synchronizealiases:
    description: Synchronize the firewall aliases.
    type: bool
  synchronizenat:
    description: Synchronize the NAT configuration.
    type: bool
  synchronizeipsec:
    description: Synchronize the IPsec configuration.
    type: bool
  synchronizeopenvpn:
    description: Synchronize the OpenVPN configuration, with the certificate authorities, the certificates and the revocation lists.
    type: bool
  synchronizedhcpd:
    description: Synchronize the settings of the DHCP server.
    type: bool
  synchronizedhcrelay:
    description: Synchronize the settings of the DHCP relay.
    type: bool
  synchronizekea6:
    description: Synchronize the settings of the DHCPv6 server. The page shows this option with the Kea DHCP backend only.
    type: bool
  synchronizedhcrelay6:
    description: Synchronize the settings of the DHCPv6 relay.
    type: bool
  synchronizewol:
    description: Synchronize the settings of Wake-on-LAN.
    type: bool
  synchronizestaticroutes:
    description: Synchronize the static routes and the gateways.
    type: bool
  synchronizevirtualip:
    description: Synchronize the virtual IPs.
    type: bool
  synchronizetrafficshaper:
    description: Synchronize the queues of the traffic shaper.
    type: bool
  synchronizetrafficshaperlimiter:
    description: Synchronize the limiters of the traffic shaper.
    type: bool
  synchronizednsforwarder:
    description: Synchronize the DNS Forwarder and the DNS Resolver.
    type: bool
  synchronizecaptiveportal:
    description: Synchronize the captive portal.
    type: bool

author: Romain Tiennot (@RomainTie)
"""

EXAMPLES = r"""
- name: Synchronize the states and the configuration to the secondary
  pfsensible.core.pfsense_hasync:
    pfsyncenabled: true
    pfsyncinterface: SYNC
    pfsyncpeerip: 192.0.2.2
    synchronizetoip: 192.0.2.2
    username: hasync
    password: "{{ hasync_password }}"
    synchronizeusers: true
    synchronizecerts: true
    synchronizerules: true
    synchronizealiases: true
    synchronizenat: true
    synchronizevirtualip: true

- name: Synchronize the states back to the primary
  pfsensible.core.pfsense_hasync:
    pfsyncenabled: true
    pfsyncinterface: SYNC
    pfsyncpeerip: 192.0.2.1

# The user is copied to the secondary by the configuration sync
- name: Change the password of the sync user
  pfsensible.core.pfsense_user:
    name: hasync
    password: "{{ hasync_password_hash }}"

- name: Switch to the new password after the next sync
  pfsensible.core.pfsense_hasync:
    password: "{{ hasync_password }}"
    password_after_sync: true
"""

RETURN = r"""
commands:
    description: Pseudo-CLI commands describing configuration changes.
    returned: always
    type: list
    elements: str
    sample: ["update hasync hasync set pfsyncenabled=True, pfsyncinterface='SYNC', pfsyncpeerip='192.0.2.2'"]
"""

import re

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.core.plugins.module_utils.module_config_base import PFSenseModuleConfigBase

# The sections the configuration sync can copy, in the order of the page
SYNC_FIELDS = [
    "synchronizeusers",
    "synchronizeauthservers",
    "synchronizecerts",
    "synchronizerules",
    "synchronizeschedules",
    "synchronizealiases",
    "synchronizenat",
    "synchronizeipsec",
    "synchronizeopenvpn",
    "synchronizedhcpd",
    "synchronizedhcrelay",
    "synchronizekea6",
    "synchronizedhcrelay6",
    "synchronizewol",
    "synchronizestaticroutes",
    "synchronizevirtualip",
    "synchronizetrafficshaper",
    "synchronizetrafficshaperlimiter",
    "synchronizednsforwarder",
    "synchronizecaptiveportal",
]
# The check boxes of the page, stored as 'on' when ticked and left out otherwise
BOOL_FIELDS = ["pfsyncenabled", "adminsync"] + SYNC_FIELDS

HASYNC_ARGUMENT_SPEC = dict(
    pfsyncenabled=dict(type="bool"),
    pfsyncinterface=dict(type="str"),
    pfhostid=dict(type="str"),
    pfsyncpeerip=dict(type="str"),
    synchronizetoip=dict(type="str"),
    username=dict(type="str"),
    password=dict(type="str", no_log=True),
    password_after_sync=dict(type="bool", default=False, no_log=False),
    adminsync=dict(type="bool"),
)
HASYNC_ARGUMENT_SPEC.update((field, dict(type="bool")) for field in SYNC_FIELDS)

# The fields of <hasync>, in the order of the page. new_password is the password the next successful sync switches to.
FIELDS = ["pfsyncenabled", "pfsyncinterface", "pfhostid", "pfsyncpeerip", "synchronizetoip", "username", "password", "new_password", "adminsync"]
FIELDS += SYNC_FIELDS
SECRET_FIELDS = ["password", "new_password"]
# The fields interfaces_sync_setup() reads
PFSYNC_FIELDS = ["pfsyncenabled", "pfsyncinterface", "pfsyncpeerip"]

# What the Save button of the page does, in two parts
PFSYNC_PHP_COMMAND = """require_once("interfaces.inc");
interfaces_sync_setup();
"""
FILTER_PHP_COMMAND = """require_once("filter.inc");
filter_configure();
"""

REDACTED = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"
REDACTED_PREVIOUS = "(previous value)"


def enabled_interface(self, name):
    """the internal name of an enabled interface, as the page lists them, or lo0. None when there is none."""
    if name == "lo0":
        return name
    interface = self.pfsense.get_interface_by_display_name(name) or name
    interface_elt = self.pfsense.get_interface_elt(interface)
    if interface_elt is None or interface_elt.find("enable") is None:
        return None
    return interface


def p2o_pfsyncinterface(self, name, params, obj):
    obj[name] = enabled_interface(self, params[name])


def p2o_lower(self, name, params, obj):
    obj[name] = params[name].lower()


def validate_pfsyncinterface(self, name):
    if enabled_interface(self, name) is None:
        raise ValueError("pfsyncinterface: '{0}' is not an enabled interface".format(name))


def validate_pfhostid(self, pfhostid):
    # The page only refuses "0", but pfctl refuses any zero host ID, such as "00"
    if pfhostid and not (re.fullmatch(r"[0-9a-fA-F]{1,8}", pfhostid) and int(pfhostid, 16)):
        raise ValueError("pfhostid must be a non-zero hexadecimal string of 8 characters or less")


def validate_pfsyncpeerip(self, address):
    if address and not self.pfsense.is_ipv4_address(address):
        raise ValueError("pfsyncpeerip must be an IPv4 address")


def validate_synchronizetoip(self, address):
    if address and not (self.pfsense.is_ipv4_address(address) or self.pfsense.is_ipv6_address(address)):
        raise ValueError("synchronizetoip must be a valid IPv4 or IPv6 address")


HASYNC_ARG_ROUTE = dict(
    pfsyncinterface=dict(parse=p2o_pfsyncinterface, validate=validate_pfsyncinterface),
    pfhostid=dict(parse=p2o_lower, validate=validate_pfhostid),
    pfsyncpeerip=dict(validate=validate_pfsyncpeerip),
    synchronizetoip=dict(validate=validate_synchronizetoip),
)


class PFSenseHASyncModule(PFSenseModuleConfigBase):
    """module managing the high availability sync settings"""

    ##############################
    # unit tests
    #
    # Must be class method for unit test usage
    @staticmethod
    def get_argument_spec():
        """return argument spec"""
        return HASYNC_ARGUMENT_SPEC

    def __init__(self, module, pfsense=None):
        super(PFSenseHASyncModule, self).__init__(
            module,
            pfsense,
            name="pfsense_hasync",
            root="pfsense",
            node="hasync",
            arg_route=HASYNC_ARG_ROUTE,
            bool_values=dict((field, (None, "on")) for field in BOOL_FIELDS),
        )
        self.apply_pfsync = False
        self.apply_filter = False

    ##############################
    # params processing
    #
    def _stored(self, field):
        hasync = self.root_elt.find(self.node)
        return hasync.findtext(field) if hasync is not None else None

    def _wanted(self, field):
        """the value the field will have: the parameter when given, else the stored one"""
        value = self.params.get(field)
        if value is None:
            return self._stored(field)
        if field in BOOL_FIELDS:
            return "on" if value else None
        return value

    def _password_after_sync(self):
        """whether the new password waits for the next successful sync, which also has to copy the new password of the user"""
        params = self.params
        password = params.get("password")
        stored = self._stored("password")
        # Without a stored password, or for another user, there is no working password to keep. An empty one cannot log in.
        if not (params["password_after_sync"] and password and stored and password != stored):
            return False
        if (self._wanted("username") or "") != (self._stored("username") or ""):
            return False

        if not self._wanted("synchronizetoip"):
            self.module.fail_json(msg="password_after_sync requires synchronizetoip, since only a successful sync switches the password")
        username = self._wanted("username") or "admin"
        if not self._wanted("synchronizeusers"):
            self.module.fail_json(msg="password_after_sync requires synchronizeusers, to copy the new password of '{0}' to the peer".format(username))
        system = self.pfsense.get_element("system")
        users = [user for user in system.findall("user") if user.findtext("name") == username] if system is not None else []
        if not users:
            self.module.fail_json(msg="password_after_sync: user '{0}' not found. The sync copies the new password of a local user".format(username))
        uid = users[0].findtext("uid") or ""
        if (not uid.isdigit() or int(uid) < 2000) and not self._wanted("adminsync"):
            self.module.fail_json(msg="password_after_sync requires adminsync, to copy the new password of '{0}' (uid below 2000) to the peer".format(username))
        return True

    def _params_to_obj(self):
        """return a dict from module params"""
        obj = super(PFSenseHASyncModule, self)._params_to_obj()
        obj.pop("password_after_sync", None)
        params = self.params

        if params.get("password") is not None:
            if self._password_after_sync():
                # rc.filter_synchronize moves it to password after a successful sync
                obj["password"] = self._stored("password")
                obj["new_password"] = params["password"]
            else:
                obj.pop("new_password", None)

        return obj

    def _get_params_to_remove(self):
        """the check boxes left out when they are not ticked, and a pending password switch that the given password cancels"""
        to_remove = super(PFSenseHASyncModule, self)._get_params_to_remove()
        if self.params.get("password") is not None:
            to_remove.append("new_password")
        return to_remove

    def _run_post(self):
        before, after = self.diff["before"], self.diff["after"]

        # What interfaces_sync_setup() and filter_configure() read. An absent pfsyncinterface, pfsyncpeerip or pfhostid works as an empty one.
        self.apply_pfsync = any((before.get(field) or "") != (after.get(field) or "") for field in PFSYNC_FIELDS)
        self.apply_filter = (before.get("pfhostid") or "") != (after.get("pfhostid") or "")

        # The diff holds the stored passwords. Ansible only hides the password given to this task: hide the stored ones too, and give
        # the previous password another placeholder so that the diff still shows a change
        for field in SECRET_FIELDS:
            if before.get(field):
                before[field] = REDACTED_PREVIOUS if after.get(field) and after[field] != before[field] else REDACTED
            if after.get(field):
                after[field] = REDACTED

    ##############################
    # run
    #
    def _update(self):
        """reconfigure pfsync and reload the rules only when needed. The page reconfigures pfsync on every save."""
        command = ""
        if self.apply_pfsync:
            command += PFSYNC_PHP_COMMAND
        if self.apply_filter:
            command += FILTER_PHP_COMMAND
        if command:
            return self.pfsense.phpshell(command)
        return ("", "", "")

    ##############################
    # Logging
    #
    @staticmethod
    def _get_obj_name():
        """return obj's name"""
        return "hasync"

    def _log_value(self, values, field):
        if field in BOOL_FIELDS:
            return "True" if values.get(field) else "False"
        value = values.get(field)
        if value is None:
            return "none"
        if field in SECRET_FIELDS and value:
            value = REDACTED
        if field == "pfsyncinterface":
            value = self.pfsense.get_interface_display_name(value)
        return "'{0}'".format(value.replace("'", "\\'"))

    def _log_fields(self, before=None):
        """generate pseudo-CLI command fields parameters"""
        if before is None:
            before = {}
        after = self.diff["after"]
        fields = []
        for field in FIELDS:
            if field in SECRET_FIELDS:
                differs = before.get(field) != after.get(field)
            else:
                differs = self._log_value(before, field) != self._log_value(after, field)
            if differs:
                fields.append("{0}={1}".format(field, self._log_value(after, field)))
        return ", ".join(fields)


def main():
    module = AnsibleModule(argument_spec=HASYNC_ARGUMENT_SPEC, supports_check_mode=True)

    pfmodule = PFSenseHASyncModule(module)
    # Pass params for testing framework
    pfmodule.run(module.params)
    pfmodule.commit_changes()


if __name__ == "__main__":
    main()
