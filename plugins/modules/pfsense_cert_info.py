#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Romain Tiennot
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type


DOCUMENTATION = """
---
module: pfsense_cert_info
short_description: List pfSense certificate authorities, certificates and revocation lists
version_added: "0.8.0"
author: Romain Tiennot (@RomainTie)
description:
  - Read the saved configuration on the managed pfSense firewall and report its certificate authorities, certificates and
    certificate revocation lists (CRLs), as System > Certificates shows them.
  - The module decodes the stored certificates and CRLs to report their subject, issuer, alternative names, serial number
    and validity. It does not check the signatures.
  - The module never returns a private key. It only tells whether an entry has one.
  - RV(certs[].used_by) and the other C(used_by) lists name what uses each entry, with the checks of the In Use column of
    the System > Certificates pages.
options:
  descr:
    description: Return only the entries with this description.
    type: str
  refid:
    description: Return only the entry with this reference ID.
    type: str
  packages:
    description:
      - Also list the installed packages that use each entry, as the System > Certificates pages do.
      - The module asks the packages that register a certificate plugin, with read-only PHP. With V(false), or when no
        package registers one, the module only reads the saved configuration.
    type: bool
    default: true
attributes:
  check_mode:
    description: Returns the same report in check mode.
    support: full
"""

EXAMPLES = """
- name: List the certificates, CAs and CRLs
  pfsensible.core.pfsense_cert_info:
  register: cert_info

- name: Fail when a certificate expires in less than 30 days
  ansible.builtin.assert:
    that: item.days_left is none or item.days_left >= 30
    fail_msg: "{{ item.descr }} expires on {{ item.not_after }}"
  loop: "{{ cert_info.certs }}"
  loop_control:
    label: "{{ item.descr }}"

- name: Show the certificate of the web GUI
  pfsensible.core.pfsense_cert_info:
    packages: false
  register: webgui_cert_info

- name: Show its expiration date
  ansible.builtin.debug:
    msg: "{{ webgui_cert_info.certs | selectattr('used_by', 'contains', 'webgui') | map(attribute='not_after') }}"
"""

RETURN = """
cas:
  description: The certificate authorities, in configuration order.
  returned: success
  type: list
  elements: dict
  contains:
    refid:
      description: Reference ID.
      type: str
    descr:
      description: Description.
      type: str
    caref:
      description: Reference ID of the CA that signed this one, or an empty string.
      type: str
    ca:
      description: Description of the CA that signed this one, or an empty string.
      type: str
    subject:
      description: Subject, formatted as the certificate pages show it. V(null) when the certificate cannot be read.
      type: str
    issuer:
      description: Issuer, formatted as the certificate pages show it.
      type: str
    self_signed:
      description: Whether the subject and the issuer are the same, as the certificate pages check it.
      type: bool
    sans:
      description: Subject alternative names, such as V(DNS:fw.example.com) or V(IP Address:192.0.2.1).
      type: list
      elements: str
    serial:
      description: Serial number, in decimal, or in hexadecimal with a V(0x) prefix when it has 128 bits or more.
      type: str
    not_before:
      description: Start of the validity, in UTC, such as V(2026-09-10T00:00:00Z).
      type: str
    not_after:
      description: End of the validity, in UTC.
      type: str
    lifetime:
      description:
        - Days from the start to the end of the validity, counted in UTC.
        - The certificate pages count in the time zone of the firewall, so they can show one day less or more near a
          daylight saving change.
      type: int
    days_left:
      description: Whole days left before the end of the validity, counted in UTC, negative once it is over.
      type: int
    has_private_key:
      description: Whether the configuration holds a private key for this entry.
      type: bool
    used_by:
      description:
        - What uses this CA. V(ipsec) (an IPsec phase 1), V(ldap) (an LDAP server over SSL/TLS or STARTTLS),
          V(openvpn_client), V(openvpn_server), and the names of the packages that use it.
      type: list
      elements: str
certs:
  description: The certificates, in configuration order. They have the fields of RV(cas), plus the ones below.
  returned: success
  type: list
  elements: dict
  contains:
    type:
      description: Certificate type as stored, such as V(server) or V(user), or an empty string.
      type: str
    autorenew:
      description: Whether pfSense renews the certificate automatically.
      type: bool
    used_by:
      description:
        - What uses this certificate. V(captiveportal) (a zone with HTTPS login), V(unbound) (the DNS Resolver over TLS),
          V(ipsec), V(kea) (Kea HA over TLS), V(openvpn_client), V(openvpn_server), V(user) (a user certificate),
          V(webgui) (the web GUI over HTTPS), and the names of the packages that use it.
      type: list
      elements: str
crls:
  description: The certificate revocation lists, in configuration order.
  returned: success
  type: list
  elements: dict
  contains:
    refid:
      description: Reference ID.
      type: str
    descr:
      description: Description.
      type: str
    caref:
      description: Reference ID of the CA of the CRL.
      type: str
    ca:
      description: Description of the CA of the CRL, or an empty string.
      type: str
    method:
      description: V(internal) for a CRL that pfSense maintains, V(existing) for an imported one.
      type: str
    issuer:
      description: Issuer, formatted as the certificate pages show it. V(null) when the CRL cannot be read.
      type: str
    not_before:
      description: Time the CRL was issued (C(thisUpdate)), in UTC.
      type: str
    not_after:
      description: Time of the next update (C(nextUpdate)), in UTC, or V(null) when the CRL has none.
      type: str
    lifetime:
      description: Days from the issue time to the next update.
      type: int
    days_left:
      description: Whole days left before the next update, negative once it is past.
      type: int
    revoked:
      description: Serial numbers of the revoked certificates, formatted as RV(cas[].serial).
      type: list
      elements: str
    used_by:
      description: What uses this CRL. V(openvpn_server), and the names of the packages that use it.
      type: list
      elements: str
duplicates:
  description: Descriptions that more than one entry of the same kind uses, whatever the filters.
  returned: success
  type: dict
  contains:
    cas:
      description: Descriptions of more than one CA.
      type: list
      elements: str
    certs:
      description: Descriptions of more than one certificate.
      type: list
      elements: str
    crls:
      description: Descriptions of more than one CRL.
      type: list
      elements: str
  sample:
    cas: []
    certs: [webConfigurator default]
    crls: []
"""

from datetime import datetime, timezone

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.core.plugins.module_utils.pfsense import PFSenseModule
from ansible_collections.pfsensible.core.plugins.module_utils.x509 import certificate_fields, crl_fields, days_between, format_name, stored_der

# The packages' answers to pkg_call_plugins(), as the certificate pages ask them and cert_usedby_description()
# lists them (read only)
PACKAGE_USERS_PHP = """require_once("config.inc");
require_once("certs.inc");
require_once("pfsense-utils.inc");
$users = array();
foreach (array("cas" => "used_ca", "certs" => "used_certificates", "crls" => "used_crl") as $kind => $event) {
    $users[$kind] = array();
    $answers = pkg_call_plugins("plugin_certificates", array("type" => "certificates", "event" => $event));
    foreach ($answers as $name => $package) {
        if (!is_array($package) || !is_array($package["certificatelist"])) {
            continue;
        }
        foreach ($package["certificatelist"] as $refid => $items) {
            if (isset($items)) {
                $users[$kind][$refid][] = $name;
            }
        }
    }
}
echo json_encode($users);"""

DATE_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def utc_now():
    """Return the current time (patched by the unit tests)."""
    return datetime.now(timezone.utc)


def _enabled(elt, key="enable"):
    """Whether the element exists and holds the key, as config_path_enabled() checks it."""
    return elt is not None and elt.find(key) is not None


def _refs(root, path, field):
    """Return the values of field in the elements at path."""
    return [elt.findtext(field) for elt in root.findall(path)]


def ca_users(root, refid):
    """What uses a CA, as the In Use column of the CA page checks it."""
    users = []
    if refid in _refs(root, "ipsec/phase1", "caref"):
        users.append("ipsec")
    for server in root.findall("system/authserver"):
        if server.findtext("ldap_caref") == refid and server.findtext("ldap_urltype") != "Standard TCP":
            users.append("ldap")
            break
    if refid in _refs(root, "openvpn/openvpn-client", "caref"):
        users.append("openvpn_client")
    if refid in _refs(root, "openvpn/openvpn-server", "caref"):
        users.append("openvpn_server")
    return users


def cert_users(root, refid):
    """What uses a certificate, as the In Use column of the certificate page checks it."""
    users = []
    for portal in root.findall("captiveportal/*"):
        if _enabled(portal) and _enabled(portal, "httpslogin") and portal.findtext("certref") == refid:
            users.append("captiveportal")
            break
    unbound = root.find("unbound")
    if _enabled(unbound) and _enabled(unbound, "enablessl") and unbound.findtext("sslcertref") == refid:
        users.append("unbound")
    if refid in _refs(root, "ipsec/phase1", "certref"):
        users.append("ipsec")
    kea_ha = root.find("kea/ha")
    if _enabled(kea_ha, "tls") and (kea_ha.findtext("scertref") == refid or (_enabled(kea_ha, "mutualtls") and kea_ha.findtext("ccertref") == refid)):
        users.append("kea")
    if refid in _refs(root, "openvpn/openvpn-client", "certref"):
        users.append("openvpn_client")
    if refid in _refs(root, "openvpn/openvpn-server", "certref"):
        users.append("openvpn_server")
    if refid in [cert.text for cert in root.findall("system/user/cert")]:
        users.append("user")
    if root.findtext("system/webgui/ssl-certref") == refid and root.findtext("system/webgui/protocol") != "http":
        users.append("webgui")
    return users


def crl_users(root, refid):
    """What uses a CRL, as pfSense's crl_in_use() checks it."""
    return ["openvpn_server"] if refid in _refs(root, "openvpn/openvpn-server", "crlref") else []


def _dates(start, end, now):
    """Return the dates, the lifetime and the days left of a validity."""
    return dict(
        not_before=start.strftime(DATE_FORMAT) if start else None,
        not_after=end.strftime(DATE_FORMAT) if end else None,
        lifetime=days_between(start, end) if start and end else None,
        days_left=days_between(now, end) if end else None,
    )


class PFSenseCertInfo(object):
    """Build the report of the certificate authorities, certificates and CRLs."""

    def __init__(self, module, pfsense):
        self.module = module
        self.root = pfsense.root
        self.pfsense = pfsense
        self.now = utc_now()
        self.ca_descrs = dict((ca.findtext("refid"), ca.findtext("descr", "")) for ca in self.root.findall("ca"))
        self.package_users = self._package_users()

    def _package_users(self):
        """Ask the packages which entries they use, when one of them registers a certificate plugin."""
        empty = dict(cas={}, certs={}, crls={})
        if not self.module.params["packages"]:
            return empty
        plugins = self.root.findall("installedpackages/package/plugins/item/type")
        if "plugin_certificates" not in [plugin.text for plugin in plugins]:
            return empty
        users = self.pfsense.php(PACKAGE_USERS_PHP)
        if not isinstance(users, dict):
            self.module.fail_json(msg="pfSense returned an invalid list of the certificates used by packages")
        for kind in empty:
            if not isinstance(users.get(kind), dict):
                users[kind] = {}
        return users

    def _entry(self, elt, kind):
        refid = elt.findtext("refid", "")
        caref = elt.findtext("caref", "")
        entry = dict(refid=refid, descr=elt.findtext("descr", ""), caref=caref, ca=self.ca_descrs.get(caref, "") if caref else "")
        if kind == "crls":
            entry.update(self._crl_fields(elt))
            users = crl_users(self.root, refid)
        else:
            if kind == "certs":
                entry.update(type=elt.findtext("type", ""), autorenew=elt.findtext("autorenew") == "enabled")
            entry.update(self._certificate_fields(elt))
            entry["has_private_key"] = bool(elt.findtext("prv"))
            users = cert_users(self.root, refid) if kind == "certs" else ca_users(self.root, refid)
        entry["used_by"] = users + [name for name in self.package_users[kind].get(refid, []) if name not in users]
        return entry

    def _warn(self, elt, what):
        self.module.warn("Cannot read the {0} of {1} ({2})".format(what, elt.findtext("descr", ""), elt.findtext("refid", "")))

    def _certificate_fields(self, elt):
        fields = dict(subject=None, issuer=None, self_signed=None, sans=[], serial=None)
        fields.update(_dates(None, None, self.now))
        if not elt.findtext("crt"):
            return fields
        try:
            der = stored_der(elt.findtext("crt"), "CERTIFICATE")
            parsed = certificate_fields(der) if der else None
        except (ValueError, IndexError):
            parsed = None
        if parsed is None:
            self._warn(elt, "certificate")
            return fields
        subject = format_name(parsed["subject"])
        issuer = format_name(parsed["issuer"]) or "unknown"
        fields.update(subject=subject, issuer=issuer, self_signed=subject == issuer, sans=parsed["sans"], serial=parsed["serial"])
        fields.update(_dates(parsed["not_before"], parsed["not_after"], self.now))
        return fields

    def _crl_fields(self, elt):
        fields = dict(method=elt.findtext("method", ""), issuer=None, revoked=[])
        fields.update(_dates(None, None, self.now))
        if not elt.findtext("text"):
            return fields
        try:
            der = stored_der(elt.findtext("text"), "X509 CRL")
            parsed = crl_fields(der) if der else None
        except (ValueError, IndexError):
            parsed = None
        if parsed is None:
            self._warn(elt, "CRL")
            return fields
        fields.update(issuer=format_name(parsed["issuer"]) or "unknown", revoked=parsed["revoked"])
        fields.update(_dates(parsed["this_update"], parsed["next_update"], self.now))
        return fields

    def run(self):
        params = self.module.params
        result = dict(changed=False, duplicates={})
        for kind, node in (("cas", "ca"), ("certs", "cert"), ("crls", "crl")):
            elts = self.root.findall(node)
            descrs = [elt.findtext("descr", "") for elt in elts]
            result["duplicates"][kind] = sorted(set(descr for descr in descrs if descrs.count(descr) > 1))
            result[kind] = [
                self._entry(elt, kind)
                for elt in elts
                if params["descr"] in (None, elt.findtext("descr", "")) and params["refid"] in (None, elt.findtext("refid", ""))
            ]
        return result


def main():
    module = AnsibleModule(
        argument_spec=dict(descr=dict(type="str"), refid=dict(type="str"), packages=dict(type="bool", default=True)),
        supports_check_mode=True,
    )
    pfsense = PFSenseModule(module)
    module.exit_json(**PFSenseCertInfo(module, pfsense).run())


if __name__ == "__main__":
    main()
