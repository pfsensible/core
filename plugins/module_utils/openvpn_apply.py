# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type


def php_string(value):
    """Return value as a single-quoted PHP string."""
    return "'" + (value or "").replace("\\", "\\\\").replace("'", "\\'") + "'"


def cleanup_php(mode, before, after):
    """Remove a deleted entry or the runtime state a resync of the new entry cannot replace."""
    if not before:
        return ""
    if mode == "csc":
        # An empty server_list applies to every server. Use the old scope even when disabling the override.
        if after and (before.get("server_list") or "") == (after.get("server_list") or ""):
            return ""
        return "openvpn_delete_csc(array('common_name' => {0}, 'server_list' => {1}));\n".format(
            php_string(before.get("common_name")), php_string(before.get("server_list"))
        )
    # openvpn_reconfigure() reuses an existing interface, even if it is the wrong type.
    if after and (before.get("dev_mode") or "tun") == after["dev_mode"]:
        return ""
    return "openvpn_delete('{0}', array('vpnid' => {1}));\n".format(mode, php_string(before["vpnid"]))


def apply_openvpn(pfsense, commands):
    """Apply the saved entries and regenerate Unbound's automatic tunnel ACLs once."""
    cmd = "require_once('openvpn.inc');\nrequire_once('services.inc');\n" + commands
    cmd += "\nif (services_unbound_configure(false) != 0) { exit(1); }\n"
    rc, stdout, stderr = pfsense.phpshell(cmd)
    if rc:
        pfsense.module.fail_json(msg="OpenVPN configuration was saved, but pfSense could not apply it", changed=True, rc=rc, stderr=stderr)
    return rc, stdout, stderr
