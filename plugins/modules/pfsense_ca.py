#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2018-2024, Orion Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

ANSIBLE_METADATA = {"metadata_version": "1.1", "status": ["preview"], "supported_by": "community"}

DOCUMENTATION = """
---
module: pfsense_ca
version_added: 0.1.0
short_description: Manage pfSense Certificate Authorities
description:
  >
    Manage pfSense Certificate Authorities
author: Orion Poplawski (@opoplawski)
notes:
options:
  name:
    description: The name of the Certificate Authority
    required: true
    type: str
  method:
    description:
      - The type of Certificate Authority to create.
      - Use the pfSense web GUI to create an intermediate CA with a signing CA.
    default: existing
    choices: [ "internal", "existing", "intermediate" ]
    type: str
  state:
    description: State in which to leave the Certificate Authority
    default: present
    choices: [ "present", "absent" ]
    type: str
  trust:
    description: Add this Certificate Authority to the Operating System Trust Store. Defaults to false.
    type: bool
    version_added: 0.5.0
  randomserial:
    description:  Use random serial numbers when signing certifices. Defaults to false.
    type: bool
    version_added: 0.5.0
  certificate:
    description:
      >
        The certificate for the Certificate Authority.  This can be in PEM form or Base64
        encoded PEM as a single string (which is how pfSense stores it).
    type: str
  crl:
    description:
      >
        The Certificate Revocation List for the Certificate Authority.  This can be in PEM
        form or Base64 encoded PEM as a single string (which is how pfSense stores it).
    required: false
    type: str
  crlname:
    description:
      >
        The name of the CRL.  This will default to name + ' CRL'.  If multiple CRLs exist
        with this name, you must specify crlrefid.
    required: false
    type: str
    version_added: 0.5.0
  crlrefid:
    description: The refrence ID of the CRL.  This will default to a unique id based on time.
    required: false
    type: str
    version_added: 0.5.0
  key:
    description:
      >
        The private key for the Certificate Authority.  This can be in PEM form or Base64
        encoded PEM as a single string (which is how pfSense stores it).
    type: str
    version_added: 0.6.2
  keytype:
    description: The key type for the internal Certificate Authority.
    default: RSA
    choices: [ "RSA", "ECDSA" ]
    type: str
  ecname:
    description: The elliptic curve name for a new ECDSA key. Use a curve supported by the target pfSense installation.
    default: 'prime256v1'
    type: str
  keylen:
    description: The length to use when generating a new RSA key, in bits
    default: '2048'
    choices: [ "1024", "2048", "3072", "4096", "6144", "7680", "8192", "15360", "16384" ]
    type: str
  digest_alg:
    description: The digest algorithm for the internal Certificate Authority.
    default: sha256
    choices: [ "sha1", "sha224", "sha256", "sha384", "sha512" ]
    type: str
  lifetime:
    description: The lifetime in days for the internal CA certificate. Use at least one day and stay within the target pfSense limit.
    default: 3650
    type: int
  dn_commonname:
    description: The Common Name of the internal Certificate Authority certificate.
    default: internal-ca
    type: str
  dn_country:
    description: The 2-letter country code of the internal Certificate Authority certificate.
    default: ''
    type: str
  dn_state:
    description: The State or Province of the internal Certificate Authority certificate.
    default: ''
    type: str
  dn_city:
    description: The City of the internal Certificate Authority certificate.
    default: ''
    type: str
  dn_organization:
    description: The Organization of the internal Certificate Authority certificate.
    default: ''
    type: str
  dn_organizationalunit:
    description: The Organizational Unit of the internal Certificate Authority certificate.
    default: ''
    type: str
  serial:
    description:
      - Number to be used as a sequential serial number for the next certificate to be signed by this CA.
      - Zero selects the initial serial value used by pfSense for an imported CA.
    type: int
    version_added: 0.5.0
"""

EXAMPLES = """
- name: Add AD Certificate Authority
  pfsense_ca:
    name: AD CA
    certificate: LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tDQpNSUlGcXpDQ0E1T2dB...
    crl: |
      -----BEGIN X509 CRL-----
      MIICazCCAVMCAQEwDQYJKoZIhvcNAQELBQAwGjEYMBYGA1UEAxMPTldSQSBPcGVu
      ...
      r0hUUy3w1trKtymlyhmd5XmYzINYp8p/Ws+boST+Fcw3chWTep/J8nKMeKESO0w=
      -----END X509 CRL-----
    state: present

- name: Remove AD Certificate Authority
  pfsense_ca:
    name: AD CA
    state: absent
"""

RETURN = """

"""

import base64
import json
import re

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.core.plugins.module_utils.module_base import PFSenseModuleBase

PFSENSE_CA_ARGUMENT_SPEC = dict(
    name=dict(required=True, type="str"),
    method=dict(type="str", default="existing", choices=["internal", "existing", "intermediate"]),
    state=dict(type="str", default="present", choices=["present", "absent"]),
    trust=dict(type="bool"),
    randomserial=dict(type="bool"),
    certificate=dict(type="str"),
    crl=dict(default=None, type="str"),
    crlname=dict(default=None, type="str"),
    crlrefid=dict(default=None, type="str"),
    key=dict(type="str", no_log=True),
    keytype=dict(type="str", default="RSA", choices=["RSA", "ECDSA"]),
    ecname=dict(type="str", default="prime256v1"),
    keylen=dict(type="str", default="2048", choices=["1024", "2048", "3072", "4096", "6144", "7680", "8192", "15360", "16384"]),
    digest_alg=dict(type="str", default="sha256", choices=["sha1", "sha224", "sha256", "sha384", "sha512"]),
    lifetime=dict(default=3650, type="int"),
    dn_commonname=dict(default="internal-ca", type="str"),
    dn_country=dict(default="", type="str"),
    dn_state=dict(default="", type="str"),
    dn_city=dict(default="", type="str"),
    dn_organization=dict(default="", type="str"),
    dn_organizationalunit=dict(default="", type="str"),
    serial=dict(type="int"),
)

# These are default but not enforced values
CA_CREATE_DEFAULT = dict(
    randomserial="disabled",
    serial="0",
    trust="disabled",
)

# Booleans that map to different values
CA_BOOL_VALUES = dict(
    randomserial=("disabled", "enabled"),
    trust=("disabled", "enabled"),
)

REDACTED = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"
REDACTED_PREVIOUS = "(previous value)"

CONTROL_CHARACTERS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
DN_CHARACTERS = re.compile(r"[^a-zA-Z0-9 '/~`!@#$%\^&*()_\-+={}[\]|;:\"<>,.?\\]")
CA_IMPORT_VALIDATION_PHP = """
require_once("certs.inc");
$input = json_decode(stream_get_contents(STDIN), true);
$certificate = base64_decode($input['certificate'], true);
if (@openssl_x509_read($certificate) === false) {
    exit(10);
}
if ($input['key'] !== null) {
    $key = @openssl_pkey_get_private(base64_decode($input['key'], true), '');
    if ($key === false) {
        exit(11);
    }
    if (!@openssl_x509_check_private_key($certificate, $key)) {
        exit(12);
    }
}
$purpose = @cert_get_purpose($certificate, false);
if ($purpose['ca'] !== 'Yes') {
    exit(13);
}
"""


class PFSenseCAModule(PFSenseModuleBase):
    """module managing pfsense certificate authorities"""

    @staticmethod
    def get_argument_spec():
        """return argument spec"""
        return PFSENSE_CA_ARGUMENT_SPEC

    def __init__(self, module, pfsense=None):
        super(PFSenseCAModule, self).__init__(
            module, pfsense, root="pfsense", node="ca", have_refid=True, create_default=CA_CREATE_DEFAULT, bool_values=CA_BOOL_VALUES
        )
        self.name = "pfsense_ca"
        self.refresh_crls = False
        self.crl = None

    ##############################
    # params processing
    #
    def _validate_params(self):
        # A key given in PEM form is encoded below. Ansible hides it only as the task gives it: leave the module arguments as
        # they are.
        params = self.params = dict(self.params)
        if params["state"] == "absent":
            return

        for param, value in params.items():
            if isinstance(value, str) and CONTROL_CHARACTERS.search(value):
                self.module.fail_json(msg=f"{param} contains invalid characters")
        if not params["name"]:
            self.module.fail_json(msg="name is required")
        if re.search(r"""[?><&/\\"']""", params["name"]):
            self.module.fail_json(msg="name contains invalid characters")

        if params["method"] == "intermediate":
            self.module.fail_json(msg="Use the pfSense web GUI to create an intermediate CA with a signing CA.")

        serial = params["serial"]
        if serial is not None:
            if serial < 0:
                self.module.fail_json(msg="serial must be non-negative")
            if serial and not self.pfsense.php(f'require_once("certs.inc");echo json_encode(cert_validate_serial("{serial}"));'):
                self.module.fail_json(msg="serial must be a valid pfSense certificate serial number")

        if params["method"] == "existing":
            self._validate_import()
        else:
            self._validate_internal_ca()

    def _validate_internal_ca(self):
        params = self.params
        if not params["dn_commonname"]:
            self.module.fail_json(msg="dn_commonname is required for an internal CA")
        for param in ("dn_commonname", "dn_state", "dn_city", "dn_organization", "dn_organizationalunit"):
            if DN_CHARACTERS.search(params[param]):
                self.module.fail_json(msg=f"{param} contains invalid characters")

        if params["lifetime"] < 1:
            self.module.fail_json(msg="lifetime must be at least 1 day")
        generation_options = self.pfsense.php(
            'require_once("certs.inc");echo json_encode(array(cert_get_max_lifetime(), array_keys(cert_build_curve_list())));'
        )
        max_lifetime, curves = generation_options
        if params["lifetime"] > max_lifetime:
            self.module.fail_json(msg=f"Lifetime is longer than the maximum allowed value ({max_lifetime})")
        if params["ecname"] not in curves:
            self.module.fail_json(msg=f"{params['ecname']} is not an elliptic curve supported by pfSense")

    def _normalize_pem(self, param, labels):
        pem = self.params[param]
        invalid_format = f"Could not recognize {param} format. Supply PEM or base64-encoded PEM."
        if not pem.lstrip().startswith("-----BEGIN "):
            try:
                pem = base64.b64decode("".join(pem.split()), validate=True).decode("utf-8")
            except ValueError:
                self.module.fail_json(msg=invalid_format)
        if CONTROL_CHARACTERS.search(pem):
            self.module.fail_json(msg=f"{param} contains invalid characters")
        if param == "key" and "ENCRYPTED" in pem:
            self.module.fail_json(msg="Encrypted private keys are not yet supported.")
        lines = pem.strip().splitlines()
        if len(lines) < 3 or not any(lines[0] == f"-----BEGIN {label}-----" and lines[-1] == f"-----END {label}-----" for label in labels):
            self.module.fail_json(msg=invalid_format)
        self.params[param] = base64.b64encode(pem.encode("utf-8")).decode("ascii")

    def _validate_import(self):
        params = self.params
        if not params["certificate"]:
            self.module.fail_json(msg='Missing required argument "certificate"')
        self._normalize_pem("certificate", ("CERTIFICATE",))
        if params["crl"] is not None:
            self._normalize_pem("crl", ("X509 CRL",))
        if params["key"]:
            self._normalize_pem("key", ("PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY"))
        else:
            params["key"] = None

        material = json.dumps({"certificate": params["certificate"], "key": params["key"]})
        rc, unused_stdout, unused_stderr = self.module.run_command(["/usr/local/bin/php", "-r", CA_IMPORT_VALIDATION_PHP], data=material)
        if rc:
            message = {
                10: "This certificate does not appear to be valid.",
                11: "The submitted private key does not appear to be valid.",
                12: "The submitted private key does not match the submitted certificate data.",
                13: "The submitted certificate does not appear to be a Certificate Authority.",
            }.get(rc, "Unable to validate CA import data with pfSense.")
            self.module.fail_json(msg=message, rc=rc)

    def _params_to_obj(self):
        """return a dict from module params"""
        params = self.params

        obj = dict()
        obj["descr"] = params["name"]
        if params["state"] == "present":
            if params["method"] == "existing":
                if "certificate" in params and params["certificate"] is not None:
                    obj["crt"] = params["certificate"]
                if params["crl"] is not None:
                    self.crl = {}
                    self.crl["method"] = "existing"
                    self.crl["text"] = params["crl"]
                    self._get_ansible_param(self.crl, "crlname", fname="descr", force=True, force_value=obj["descr"] + " CRL")
                    self._get_ansible_param(self.crl, "crlrefid", fname="refid")
                if params["key"] is not None:
                    obj["prv"] = params["key"]

        for arg in CA_BOOL_VALUES:
            self._get_ansible_param_bool(obj, arg, value=CA_BOOL_VALUES[arg][1], value_false=CA_BOOL_VALUES[arg][0])

        self._get_ansible_param(obj, "serial")

        return obj

    ##############################
    # XML processing
    #
    def _find_crl_for_ca(self, caref):
        result = self.root_elt.findall("crl[caref='{0}']".format(caref))
        if len(result) == 1:
            return result[0]
        elif len(result) > 1:
            self.module.fail_json(msg="Found multiple CRLs for caref {0}, you must specify crlname or crlrefid.".format(caref))
        else:
            return None

    def _find_crl_by_name(self, crlname):
        result = self.root_elt.findall("crl[descr='{0}']".format(crlname))
        if len(result) == 1:
            return result[0]
        elif len(result) > 1:
            self.module.fail_json(msg="Found multiple CRLs for name {0}, you must specify crlrefid.".format(crlname))
        else:
            return None

    def _find_crl_by_refid(self, crlrefid):
        result = self.root_elt.findall("crl[refid='{0}']".format(crlrefid))
        if len(result) == 1:
            return result[0]
        elif len(result) > 1:
            self.module.fail_json(msg="Found multiple CRLs for refid {0}.  This is an unsupported condition".format(crlrefid))
        else:
            return None

    def _copy_and_add_target(self):
        """populate the XML target_elt"""
        self.pfsense.copy_dict_to_element(self.obj, self.target_elt)
        self.diff["after"] = self.pfsense.element_to_dict(self.target_elt)
        self.root_elt.insert(self._find_last_element_index(), self.target_elt)
        if self.crl is not None:
            crl_elt = self.pfsense.new_element("crl")
            self.crl["caref"] = self.obj["refid"]
            if "refid" not in self.crl:
                self.crl["refid"] = self.pfsense.uniqid()
            self.pfsense.copy_dict_to_element(self.crl, crl_elt)
            self.diff["after"]["crl"] = self.crl["text"]
            self.pfsense.root.append(crl_elt)
            self.refresh_crls = True

    def _copy_and_update_target(self):
        """update the XML target_elt"""
        (before, changed) = super(PFSenseCAModule, self)._copy_and_update_target()

        if self.crl is not None:
            crl_elt = None

            # If a crlrefid is specified, update it or create a new one with that refid
            if self.params["crlrefid"] is not None:
                crl_elt = self._find_crl_by_refid(self.params["crlrefid"])
                self.crl["refid"] = self.params["crlrefid"]
            else:
                if self.params["crlname"] is not None:
                    crl_elt = self._find_crl_by_name(self.params["crlname"])
                if crl_elt is None:
                    crl_elt = self._find_crl_for_ca(self.target_elt.find("refid").text)

            if crl_elt is None:
                changed = True
                crl_elt = self.pfsense.new_element("crl")
                self.crl["caref"] = self.target_elt.find("refid").text
                if "refid" not in self.crl:
                    self.crl["refid"] = self.pfsense.uniqid()
                self.pfsense.copy_dict_to_element(self.crl, crl_elt)
                # Add after the existing ca entry
                self.pfsense.root.insert(self._find_this_element_index() + 1, crl_elt)
                self.refresh_crls = True
            else:
                before["crl"] = crl_elt.find("text").text
                before["crlname"] = crl_elt.find("descr").text
                if "crlname" not in self.crl:
                    self.crl["descr"] = before["crlname"]
                before["crlrefid"] = crl_elt.find("refid").text
                if "refid" not in self.crl:
                    self.crl["refid"] = before["crlrefid"]
                if self.pfsense.copy_dict_to_element(self.crl, crl_elt):
                    changed = True
                    self.refresh_crls = True
            self.diff["after"]["crl"] = self.crl["text"]
            self.diff["after"]["crlname"] = self.crl["descr"]
            self.diff["after"]["crlrefid"] = self.crl["refid"]

        return (before, changed)

    ##############################
    # run
    #
    def _run_post(self):
        # The diff holds the stored CA, and config.xml holds its key base64 encoded. Ansible only hides the key given to this
        # task, as given: hide the stored keys too, and give the previous key another placeholder so that the diff still shows
        # a change
        before, after = dict(self.diff["before"]), dict(self.diff["after"])
        if before.get("prv"):
            before["prv"] = REDACTED_PREVIOUS if after.get("prv") and after["prv"] != before["prv"] else REDACTED
        if after.get("prv"):
            after["prv"] = REDACTED
        self.diff["before"], self.diff["after"] = before, after

    def _update(self):
        rc, stdout, stderr = 0, "", ""
        if self.params["state"] == "present":
            if self.params["method"] == "existing":
                # ca_import will base64 encode the cert + key and will fix 'caref' for CAs that reference each other
                # $ca needs to be an existing reference (particularly 'refid' must be set) before calling ca_import
                rc, stdout, stderr = self.pfsense.phpshell(
                    """
                    require_once("certs.inc");
                    $caent =& lookup_ca('{refid}');
                    $ca =& $caent['item'];
                    if (ca_import($ca, base64_decode($ca['crt']), base64_decode($ca['prv'] ?? ''), $ca['serial'] ?? '') === false) exit(1);
                    config_set_path("ca/{{$caent['idx']}}", $ca);
                    $written = write_config('Update CA reference');
                    if ($written === false || $written === -1) exit(1);
                    ca_setup_trust_store();
                    cert_restart_services(ca_get_all_services('{refid}'));""".format(refid=self.target_elt.find("refid").text)
                )
                if rc == 0 and self.refresh_crls:
                    rc, crl_stdout, crl_stderr = self.pfsense.phpshell("""
                        require_once("openvpn.inc");
                        openvpn_refresh_crls();
                        require_once("vpn.inc");
                        if (ipsec_configure() < 0) exit(1);""")
                    stdout += crl_stdout
                    stderr += crl_stderr

            if self.params["method"] == "internal":
                dn = {"commonName": self.params["dn_commonname"]}
                for param, field in (
                    ("dn_country", "countryName"),
                    ("dn_state", "stateOrProvinceName"),
                    ("dn_city", "localityName"),
                    ("dn_organization", "organizationName"),
                    ("dn_organizationalunit", "organizationalUnitName"),
                ):
                    if self.params[param]:
                        dn[field] = self.params[param]
                options = {param: self.params[param] for param in ("keylen", "lifetime", "digest_alg", "keytype", "ecname")}
                options["dn"] = dn
                encoded = base64.b64encode(json.dumps(options).encode("utf-8")).decode("ascii")
                rc, stdout, stderr = self.pfsense.phpshell(
                    """
                    $caent =& lookup_ca('{refid}');
                    $ca =& $caent['item'];

                    $options = json_decode(base64_decode('{encoded}'), true);
                    if (!ca_create($ca, $options['keylen'], $options['lifetime'], $options['dn'],
                                   $options['digest_alg'], $options['keytype'], $options['ecname'])) {{
                        print("ca_create failed");
                        $input_errors = array();
                        while ($ssl_err = openssl_error_string()) {{
                            if (strpos($ssl_err, 'NCONF_get_string:no value') === false) {{
                                array_push($input_errors, "openssl library returns: " . $ssl_err);
                            }}
                        }}
                        print_r($input_errors);
                        exit(1);
                    }}
                    $savemsg = sprintf(gettext("Created internal Certificate Authority %s"), $ca['descr']);
                    config_set_path("ca/{{$caent['idx']}}", $ca);
                    $written = write_config($savemsg);
                    if ($written === false || $written === -1) exit(1);
                    ca_setup_trust_store();""".format(
                        refid=self.target_elt.find("refid").text,
                        encoded=encoded,
                    )
                )

        return rc, stdout, stderr

    def _pre_remove_target_elt(self):
        self.diff["after"] = {}
        if self.target_elt is not None:
            self.diff["before"] = self.pfsense.element_to_dict(self.target_elt)
            crl_elt = self._find_crl_for_ca(self.target_elt.find("refid").text)
            self.elements.remove(self.target_elt)
            if crl_elt is not None:
                self.diff["before"]["crl"] = crl_elt.find("text").text
                self.root_elt.remove(crl_elt)
        else:
            self.diff["before"] = {}


def main():
    module = AnsibleModule(argument_spec=PFSENSE_CA_ARGUMENT_SPEC, supports_check_mode=True)

    pfmodule = PFSenseCAModule(module)
    pfmodule.run(module.params)
    pfmodule.commit_changes()


if __name__ == "__main__":
    main()
