#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Romain Tiennot
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type


DOCUMENTATION = """
---
module: pfsense_config_info
short_description: Return parts of the pfSense configuration, without its secrets
version_added: "0.8.0"
author: Romain Tiennot (@RomainTie)
description:
  - Read the saved configuration on the managed pfSense firewall and return the value at each given path, as pfSense's
    C(config_get_path()) returns it.
  - This lets a playbook check settings that no module manages, such as sections that must stay empty, without PHP.
  - The module never returns a secret. The value of a field that holds one is replaced by V(VALUE_SPECIFIED_IN_NO_LOG_PARAMETER)
    when it is set, and stays an empty string when it is not, so that a playbook can still check whether it is set.
  - A field holds a secret when its name is a known secret field (always hidden), or when its name looks like one (hidden
    unless O(reveal) names it). Names are compared in lowercase, as pfSense's XML parser reads them.
  - The known secret fields are the private keys of certificates (C(prv)), password hashes (C(bcrypt-hash), C(sha512-hash),
    C(md5-hash)), C(password), the IPsec, OpenVPN and WireGuard keys (C(pre-shared-key), C(ipsecpsk), C(shared_key), C(tls)
    in an OpenVPN server or client, C(privatekey), C(presharedkey)), the LDAP, RADIUS and SNMP secrets (C(ldap_bindpw),
    C(radius_secret), C(radius_secret2), C(rocommunity), C(trapstring)), C(encryption_password) (AutoConfigBackup), the
    dynamic DNS keys (C(ddnsdomainkey), C(keydata)), C(source_hash_key), the notification API tokens (C(api), C(apikey)), the
    files that pfSense keeps in its configuration, such as the SSH host keys and the DHCP leases (C(xmldata), and C(data) in
    C(xmldatafile)), and the raw configurations of the FRR package (C(frr), C(zebra), C(bgpd), C(ospfd), C(ospf6d), C(ripd),
    C(staticd), C(bfdd) and their C(*running) copies).
  - A name looks like a secret when it contains C(pass), C(secret), C(psk), C(pre-shared), C(preshared), C(private),
    C(token), C(apikey), C(api_key), C(community), C(credential), C(seed) or C(salt), or ends with C(key), C(hash), C(pin),
    C(pw) or C(pwd).
  - Other fields that store text written by the user, such as custom options, are returned as they are, and so are the
    fields of packages that keep a secret under a name that does not look like one. Do not ask for them if they may hold a
    secret.
options:
  paths:
    description:
      - The paths to return, in the format of C(config_get_path()) without a leading or trailing slash. Element names are
        separated by C(/), and an entry of a list is given by its position, from V(0), such as V(system/user/0/name).
    type: list
    elements: str
    required: true
  reveal:
    description:
      - Names of fields to return as they are, although their name looks like a secret, such as V(nologdefaultpass).
      - The module fails when a known secret field is named.
    type: list
    elements: str
    default: []
  history:
    description:
      - Also return the entries of Diagnostics > Backup & Restore > Config History, in RV(history).
      - pfSense keeps a copy of the configuration there before each change, so these are the previous configurations. The
        current configuration is not an entry. Its time and description are at the path V(revision).
      - This reads the cache file of the history with PHP. Only the time, description, version and size of each entry are
        returned, never the saved configurations.
    type: bool
    default: false
attributes:
  check_mode:
    description: Returns the same values in check mode.
    support: full
"""

EXAMPLES = """
- name: Read what no module manages
  pfsensible.core.pfsense_config_info:
    paths:
      - dhcpbackend
      - schedules
      - hasync
      - system/user
  register: config_info

- name: Check the DHCP server backend and that no schedule exists
  ansible.builtin.assert:
    that:
      - config_info.config.dhcpbackend == 'kea'
      - config_info.config.schedules in [none, '']

- name: Check that the backup node of a HA pair syncs to nobody, without reading its password
  ansible.builtin.assert:
    that: config_info.config.hasync.password | default('') == ''

- name: List the users that the playbook does not know
  ansible.builtin.debug:
    msg: "{{ config_info.config['system/user'] | map(attribute='name') | difference(['admin']) }}"

- name: Read a setting whose name looks like a secret
  pfsensible.core.pfsense_config_info:
    paths:
      - syslog/nologdefaultpass
    reveal:
      - nologdefaultpass

- name: Read the time of the last change on the primary node of a HA pair
  pfsensible.core.pfsense_config_info:
    paths:
      - revision/time
  register: primary

# The merge is the current revision of the backup node until this node saves a change of its own, then it is in the history
- name: Wait for the backup node to merge this change
  pfsensible.core.pfsense_config_info:
    paths:
      - revision
    history: true
  delegate_to: "{{ ha_peer }}"
  register: peer
  until: >-
    ([peer.config.revision | combine({'time': peer.config.revision.time | int})] + peer.history)
    | selectattr('time', 'ge', primary.config['revision/time'] | int)
    | selectattr('description', 'search', 'from XMLRPC client')
    | list | length > 0
  retries: 24
  delay: 5
"""

RETURN = """
config:
  description:
    - The value at each path of O(paths), keyed by the path.
    - An element with child elements gives a dict and a field gives a string, empty for an empty element. The elements that
      pfSense reads as lists, such as C(rule), C(user) or C(phase1), give a list, even with a single entry. A path that does
      not exist gives V(null).
  returned: success
  type: dict
  sample:
    dhcpbackend: kea
    schedules: null
    hasync:
      pfsyncenabled: "on"
      pfsyncpeerip: 192.0.2.2
      synchronizetoip: 192.0.2.2
      username: admin
      password: VALUE_SPECIFIED_IN_NO_LOG_PARAMETER
    system/user:
      - name: admin
        uid: "0"
        scope: system
        bcrypt-hash: VALUE_SPECIFIED_IN_NO_LOG_PARAMETER
history:
  description:
    - The entries of Diagnostics > Backup & Restore > Config History, newest first. A missing or unreadable cache file
      gives an empty list.
  returned: when O(history=true)
  type: list
  elements: dict
  contains:
    time:
      description: When this configuration was saved, in seconds since the epoch. It is the C(revision/time) that it holds.
      type: int
    description:
      description: The description of the change, with the user and the address that made it when pfSense knows them.
      type: str
    version:
      description: The version of the configuration format.
      type: str
    filesize:
      description: The size of the saved configuration, in bytes.
      type: int
  sample:
    - time: 1764424212
      description: "admin@192.0.2.10 (Local Database): Firewall: Rules - saved/edited a firewall rule."
      version: "24.0"
      filesize: 41230
    - time: 1764423958
      description: Merged in config (aliases, filter, nat sections) from XMLRPC client.
      version: "24.0"
      filesize: 41105
"""

import re

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.core.plugins.module_utils.pfsense import PFSenseModule

REDACTED = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"

# The elements that pfSense's XML parser reads as lists (listtags() in xmlparse.inc)
LIST_TAGS = frozenset(
    (
        "acls alias aliasurl allowedip allowedhostname authserver bridged build_port_path ca cacert cert crl clone config "
        "container columnitem checkipservice depends_on_package disk dnsserver dnsupdate domainoverrides dyndns earlyshellcmd "
        "element encryption-algorithm-option field fieldname gateway_item gateway_group gif gre group hash-algorithm-option "
        "hosts ifgroupentry igmpentry interface_array item key lagg laggroup lbaction lbpool l7rules lbprotocol member menu "
        "tab mobilekey mobilegroup monitor_type mount npt ntpserver onetoone openvpn-server openvpn-client openvpn-csc option "
        "package passthrumac phase1 phase2 ppp pppoe priv proxyarpnet pool qinqentry queue pages pipe radnsserver roll route "
        "row rrddatafile rule schedule service servernat servers sshkeyfile serversdisabled shellcmd staticmap subqueue "
        "switch swport timerange tunnel user vip virtual_server vlan vlangroup voucherdbfile vxlan wgpeer winsserver wolentry "
        "widget xmldatafile"
    ).split()
)

# The fields that hold a secret, by name, or by the name of their parent and their own name
SECRET_FIELDS = frozenset(
    (
        "prv bcrypt-hash sha512-hash md5-hash password pre-shared-key ipsecpsk shared_key openvpn-server/tls openvpn-client/tls "
        "privatekey presharedkey ldap_bindpw radius_secret radius_secret2 rocommunity trapstring encryption_password "
        "ddnsdomainkey keydata source_hash_key api apikey xmldata xmldatafile/data frr zebra bgpd ospfd ospf6d ripd staticd bfdd frrrunning "
        "zebrarunning bgpdrunning ospfdrunning ospf6drunning ripdrunning staticdrunning bfddrunning"
    ).split()
)
SECRET_NAMES = frozenset(field.split("/")[-1] for field in SECRET_FIELDS)

SECRET_NAME_RE = re.compile(r"pass|secret|psk|pre-?shared|private|token|api_?key|community|credential|seed|salt|(key|hash|pin|pw|pwd)$")

INDEX_RE = re.compile(r"^(0|[1-9][0-9]*)$")

# Config History is the cache file that diag_confbak.php and get_backups() read, in PHP's serialize() format, keyed by
# time. get_backups() is not loaded with config.inc on every version, so the file is read here, without any object.
HISTORY_PHP_COMMAND = """
$cache = @unserialize((string)@file_get_contents("/cf/conf/backup/backup.cache"), ["allowed_classes" => false]);
$history = [];
foreach ((is_array($cache) ? $cache : []) as $time => $backup) {
    if (is_array($backup)) {
        $history[] = [
            "time" => (int)$time,
            "description" => (string)($backup["description"] ?? ""),
            "version" => (string)($backup["version"] ?? ""),
            "filesize" => (int)($backup["filesize"] ?? 0),
        ];
    }
}
echo json_encode($history, JSON_INVALID_UTF8_SUBSTITUTE);
"""


class PFSenseConfigInfo(object):
    """Return the values at configuration paths, as config_get_path() does, without the secrets."""

    def __init__(self, module, pfsense):
        self.module = module
        self.pfsense = pfsense
        self.root = pfsense.root
        # pfSense's XML parser lowercases the element names, so secrets are found whatever the case
        self.reveal = frozenset(name.lower() for name in module.params["reveal"])
        refused = sorted(self.reveal & SECRET_NAMES)
        if refused:
            module.fail_json(msg="pfsense_config_info never returns the secret fields {0}".format(", ".join(refused)))

    def hidden(self, parent, name):
        """Whether the field name, in the element parent, holds a secret."""
        name = name.lower()
        parent = (parent or "").lower()
        if name in SECRET_FIELDS or "{0}/{1}".format(parent, name) in SECRET_FIELDS:
            return True
        return SECRET_NAME_RE.search(name) is not None and name not in self.reveal

    @staticmethod
    def entries(elt, tag):
        """The children of elt with this tag. pfSense's XML parser drops the empty entries of a list."""
        children = [child for child in elt if child.tag == tag]
        if tag in LIST_TAGS:
            return [child for child in children if len(child) or PFSenseConfigInfo.text(child)]
        return children

    @staticmethod
    def text(elt):
        """The text of a field, as pfSense's XML parser keeps it."""
        text = elt.text or ""
        return text.strip("\t\n\r") if text.strip() else ""

    def value(self, elt, parent):
        """The value of an element whose parent has this name, with the secrets replaced."""
        if not len(elt):
            text = self.text(elt)
            return REDACTED if text and self.hidden(parent, elt.tag) else text
        result = {}
        for tag in dict.fromkeys(child.tag for child in elt):
            values = [self.value(child, elt.tag) for child in self.entries(elt, tag)]
            result[tag] = values if tag in LIST_TAGS or len(values) > 1 else values[0]
        return result

    def get(self, path):
        """Return the value at path, or None when it does not exist."""
        node = self.root
        parent = None
        for key in path.split("/"):
            if isinstance(node, list):
                if not INDEX_RE.match(key) or int(key) >= len(node):
                    return None
                node = node[int(key)]
            elif any(child.tag == key for child in node):
                parent = node.tag
                children = self.entries(node, key)
                node = children if key in LIST_TAGS or len(children) > 1 else children[0]
            else:
                return None
        if isinstance(node, list):
            return [self.value(elt, parent) for elt in node]
        return self.value(node, parent)

    def history(self):
        """Return the entries of Config History, newest first."""
        return sorted(self.pfsense.php(HISTORY_PHP_COMMAND), key=lambda entry: entry["time"], reverse=True)

    def run(self):
        config = {}
        for path in self.module.params["paths"]:
            if not path or "//" in path or path.startswith("/") or path.endswith("/"):
                self.module.fail_json(msg="Invalid configuration path: '{0}'".format(path))
            config[path] = self.get(path)
        result = dict(changed=False, config=config)
        if self.module.params["history"]:
            result["history"] = self.history()
        return result


def main():
    module = AnsibleModule(
        argument_spec=dict(
            paths=dict(type="list", elements="str", required=True),
            reveal=dict(type="list", elements="str", default=[]),
            history=dict(type="bool", default=False),
        ),
        supports_check_mode=True,
    )
    pfsense = PFSenseModule(module)
    module.exit_json(**PFSenseConfigInfo(module, pfsense).run())


if __name__ == "__main__":
    main()
