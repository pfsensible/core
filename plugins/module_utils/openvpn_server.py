# -*- coding: utf-8 -*-

# Copyright: (c) 2020-2022, Orion Poplawski <orion@nwra.com>
# Copyright: (c) 2020, Frederic Bor <frederic.bor@wanadoo.fr>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import base64
import re

from ansible_collections.pfsensible.core.plugins.module_utils.module_base import PFSenseModuleBase

OPENVPN_SERVER_ARGUMENT_SPEC = dict(
    name=dict(required=True, type="str"),
    mode=dict(type="str", choices=["p2p_tls", "p2p_shared_key", "server_tls", "server_tls_user", "server_user"]),
    dco=dict(default=False, required=False, type="bool"),
    authmode=dict(default=list(), required=False, type="list", elements="str"),
    state=dict(default="present", choices=["present", "absent"]),
    custom_options=dict(default=None, required=False, type="str"),
    disable=dict(default=False, required=False, type="bool"),
    interface=dict(default="wan", required=False, type="str"),
    local_port=dict(default=1194, required=False, type="int"),
    protocol=dict(default="UDP4", required=False, choices=["UDP4", "TCP4"]),
    dev_mode=dict(default="tun", required=False, choices=["tun", "tap"]),
    tls=dict(required=False, type="str", no_log=True),
    tls_type=dict(default="auth", required=False, choices=["auth", "crypt"]),
    ca=dict(required=False, type="str"),
    crl=dict(required=False, type="str"),
    cert=dict(required=False, type="str"),
    cert_depth=dict(default=1, required=False, type="int"),
    strictusercn=dict(default=False, required=False, type="bool"),
    remote_cert_tls=dict(default=False, required=False, type="bool"),
    shared_key=dict(required=False, type="str", no_log=True),
    dh_length=dict(default=2048, required=False, type="int"),
    ecdh_curve=dict(default="none", required=False, choices=["none", "prime256v1", "secp384r1", "secp521r1"]),
    data_ciphers=dict(
        default=["AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"],
        required=False,
        choices=["AES-256-CBC", "AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"],
        type="list",
        elements="str",
    ),
    data_ciphers_fallback=dict(default="AES-256-CBC", required=False, choices=["AES-256-CBC", "AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"]),
    digest=dict(default="SHA256", required=False, type="str"),
    tunnel_network=dict(default="", required=False, type="str"),
    tunnel_networkv6=dict(default="", required=False, type="str"),
    local_network=dict(default="", required=False, type="str"),
    local_networkv6=dict(default="", required=False, type="str"),
    remote_network=dict(default="", required=False, type="str"),
    remote_networkv6=dict(default="", required=False, type="str"),
    gwredir=dict(default=False, required=False, type="bool"),
    gwredir6=dict(default=False, required=False, type="bool"),
    maxclients=dict(default=None, required=False, type="int"),
    duplicate_cn=dict(required=False, type="bool"),
    connlimit=dict(required=False, type="int"),
    allow_compression=dict(default="no", required=False, choices=["no", "asym", "yes"]),
    compression=dict(default="", required=False, choices=["", "none", "stub", "stub-v2", "lz4", "lz4-v2", "lzo", "noadapt", "adaptive", "yes", "no"]),
    compression_push=dict(default=False, required=False, type="bool"),
    passtos=dict(default=False, required=False, type="bool"),
    client2client=dict(default=False, required=False, type="bool"),
    dynamic_ip=dict(default=False, required=False, type="bool"),
    topology=dict(default="subnet", required=False, choices=["net30", "subnet"]),
    inactive_seconds=dict(default=0, required=False, type="int"),
    keepalive_interval=dict(default=10, required=False, type="int"),
    keepalive_timeout=dict(default=60, required=False, type="int"),
    exit_notify=dict(default="none", required=False, choices=["none", "1", "2"]),
    dns_domain=dict(default="", required=False, type="str"),
    dns_server1=dict(default="", required=False, type="str"),
    dns_server2=dict(default="", required=False, type="str"),
    dns_server3=dict(default="", required=False, type="str"),
    dns_server4=dict(default="", required=False, type="str"),
    push_register_dns=dict(default=False, required=False, type="bool"),
    netbios_enable=dict(required=False, type="bool"),
    netbios_ntype=dict(required=False, choices=["none", "b-node", "p-node", "m-node", "h-node"]),
    netbios_scope=dict(required=False, type="str"),
    wins_server1=dict(required=False, type="str"),
    wins_server2=dict(required=False, type="str"),
    nbdd_server1=dict(required=False, type="str"),
    nbdd_server2=dict(required=False, type="str"),
    username_as_common_name=dict(default=False, required=False, type="bool"),
    create_gw=dict(default="both", required=False, type="str", choices=["both", "v4only", "v6only"]),
    verbosity_level=dict(default=1, required=False, type="int"),
)

# The NetBIOS node types of the web GUI ($netbios_nodetypes in guiconfig.inc), stored by number
OPENVPN_NETBIOS_NODE_TYPES = {"none": "0", "b-node": "1", "p-node": "2", "m-node": "4", "h-node": "8"}

# The NetBIOS options, stored only while NetBIOS is enabled
OPENVPN_NETBIOS_SERVERS = ["wins_server1", "wins_server2", "nbdd_server1", "nbdd_server2"]
OPENVPN_NETBIOS_FIELDS = ["netbios_ntype", "netbios_scope"] + OPENVPN_NETBIOS_SERVERS

OPENVPN_SERVER_REQUIRED_IF = [
    ["state", "present", ["mode"]],
    ["mode", "p2p_tls", ["ca"]],
    ["mode", "server_tls", ["ca"]],
    ["mode", "server_tls_user", ["ca"]],
    ["mode", "p2p_shared_key", ["shared_key"]],
]

OPENVPN_SERVER_PHP_COMMAND_PREFIX = """
require_once('openvpn.inc');
alias_make_table();
$ovpn = config_get_path('openvpn/openvpn-server')[{idx}];
"""

OPENVPN_SERVER_PHP_COMMAND_SET = (
    OPENVPN_SERVER_PHP_COMMAND_PREFIX
    + """
openvpn_resync('server',$ovpn);
openvpn_resync_csc_all();
"""
)

# Run once config.xml no longer holds the server: openvpn_delete() only needs its vpnid.
OPENVPN_SERVER_PHP_COMMAND_DEL = """
require_once('openvpn.inc');
openvpn_delete('server', array('vpnid' => '{vpnid}'));
"""

# Define the line endings in bytes for binary mode
UNIX_LINE_ENDING = b"\n"
WINDOWS_LINE_ENDING = b"\r\n"

REDACTED = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"


class PFSenseOpenVPNServerModule(PFSenseModuleBase):
    """module managing pfSense OpenVPN configuration"""

    @staticmethod
    def get_argument_spec():
        """return argument spec"""
        return OPENVPN_SERVER_ARGUMENT_SPEC

    ##############################
    # init
    #
    def __init__(self, module, pfsense=None):
        super(PFSenseOpenVPNServerModule, self).__init__(module, pfsense)
        self.name = "pfsense_openvpn_server"
        self.root_elt = self.pfsense.get_element("openvpn", create_node=True)
        self.obj = dict()

        cmd = 'require_once("openvpn.inc");;$digestlist = openvpn_get_digestlist();echo json_encode($digestlist);'
        self.digestlist = self.pfsense.php(cmd)

    ##############################
    # params processing
    #
    def _get_digest_name(self, digest: str):
        for dname, ddescr in self.digestlist.items():
            if digest == dname or digest == ddescr:
                return dname
        self.module.fail_json(msg=f"Invalid digest '{digest}'")

    def _params_to_obj(self):
        """return dict from module params"""
        obj = dict()
        obj["description"] = self.params["name"]
        if self.params["state"] == "present":
            obj["custom_options"] = self.params["custom_options"]
            # The web GUI stores <disable/>
            self._get_ansible_param_bool(obj, "disable", value="")
            self._get_ansible_param_bool(obj, "strictusercn")
            self._get_ansible_param_bool(obj, "remote_cert_tls")
            obj["mode"] = self.params["mode"]
            obj["dev_mode"] = self.params["dev_mode"]
            obj["interface"], address = self.pfsense.get_openvpn_bind(self.params["interface"])
            if address:
                obj["ipaddr"] = address
            obj["protocol"] = self.params["protocol"]
            obj["local_port"] = str(self.params["local_port"])
            self._get_ansible_param(obj, "maxclients")
            # The web GUI stores <duplicate_cn/>
            self._get_ansible_param_bool(obj, "duplicate_cn", value="")
            self._get_ansible_param(obj, "connlimit")
            self._netbios_to_obj(obj)
            obj["verbosity_level"] = str(self.params["verbosity_level"])
            obj["data_ciphers_fallback"] = self.params["data_ciphers_fallback"]
            obj["data_ciphers"] = ",".join(self.params["data_ciphers"])
            self._get_ansible_param_bool(obj, "gwredir", force=True, value="yes")
            self._get_ansible_param_bool(obj, "gwredir6", force=True, value="yes")
            self._get_ansible_param_bool(obj, "compression_push", force=True, value="yes", value_false="")
            self._get_ansible_param_bool(obj, "passtos", force=True, value="yes", value_false="")
            self._get_ansible_param_bool(obj, "client2client", force=True, value="yes", value_false="")
            self._get_ansible_param_bool(obj, "dynamic_ip", force=True, value="yes", value_false="")
            self._get_ansible_param_bool(obj, "push_register_dns")
            self._get_ansible_param_bool(obj, "username_as_common_name", force=True, value="enabled", value_false="disabled")
            obj["digest"] = self._get_digest_name(self.params["digest"])
            obj["tunnel_network"] = self.params["tunnel_network"]
            obj["tunnel_networkv6"] = self.params["tunnel_networkv6"]
            obj["local_network"] = self.params["local_network"]
            obj["local_networkv6"] = self.params["local_networkv6"]
            obj["remote_network"] = self.params["remote_network"]
            obj["remote_networkv6"] = self.params["remote_networkv6"]
            obj["allow_compression"] = self.params["allow_compression"]
            obj["compression"] = self.params["compression"]
            obj["topology"] = self.params["topology"]
            self._get_ansible_param(obj, "inactive_seconds")
            self._get_ansible_param(obj, "keepalive_interval")
            self._get_ansible_param(obj, "keepalive_timeout")
            obj["exit_notify"] = self.params["exit_notify"]
            obj["create_gw"] = self.params["create_gw"]

            if "user" in self.params["mode"]:
                obj["authmode"] = ",".join(self.params["authmode"])

            # Every mode except p2p_shared_key needs a CA, a server certificate
            # and DH parameters, including server_user (Remote Access, User Auth).
            if self.params["mode"] != "p2p_shared_key":
                # Find the caref id for the named CA
                if self.params is not None:
                    ca_elt = self.pfsense.find_ca_elt(self.params["ca"])
                    if ca_elt is None:
                        self.module.fail_json(msg="{0} is not a valid certificate authority".format(self.params["ca"]))
                    obj["caref"] = ca_elt.find("refid").text
                # Find the crlref id for the named CRL if any
                if self.params["crl"] is not None:
                    crl_elt = self.pfsense.find_crl_elt(self.params["crl"])
                    if crl_elt is None:
                        self.module.fail_json(msg="{0} is not a valid certificate revocation list".format(self.params["crl"]))
                    obj["crlref"] = crl_elt.find("refid").text
                else:
                    obj["crlref"] = ""
                # Find the certref id for the named certificate if any
                if self.params["cert"] is not None:
                    cert_elt = self.pfsense.find_cert_elt(self.params["cert"])
                    if cert_elt is None:
                        self.module.fail_json(msg="{0} is not a valid certificate".format(self.params["cert"]))
                    obj["certref"] = cert_elt.find("refid").text

                obj["cert_depth"] = str(self.params["cert_depth"])
                obj["dh_length"] = str(self.params["dh_length"])
                obj["ecdh_curve"] = self.params["ecdh_curve"]
                self._get_ansible_param(obj, "tls")

            if self.params["tls"] is not None:
                obj["tls"] = self.params["tls"]
                obj["tls_type"] = self.params["tls_type"]

            if "server" in self.params["mode"]:
                obj["dns_domain"] = self.params["dns_domain"]
                obj["dns_server1"] = self.params["dns_server1"]
                obj["dns_server2"] = self.params["dns_server2"]
                obj["dns_server3"] = self.params["dns_server3"]
                obj["dns_server4"] = self.params["dns_server4"]

            if self.params["mode"] == "p2p_shared_key":
                obj["shared_key"] = self.params["shared_key"]

            if self.params["dco"]:
                if not self.pfsense.is_ce_version():
                    self._get_ansible_param_bool(obj, "dco", force=True, value="enabled", value_false="disabled")
                    # these are requirements for DCO
                    obj["allow_compression"] = "no"
                    obj["data_ciphers_fallback"] = "AES-256-GCM"
                    obj.pop("compression")
                    obj.pop("compression_push")
                else:
                    self.module.warn("DCO option specified but not supported on CE versions, ignoring...")

        return obj

    def _netbios_to_obj(self, obj):
        """set the NetBIOS options into obj as vpn_openvpn_server.php stores them"""
        params = self.params
        if params["netbios_enable"] is None:
            return
        # yes, or an empty element, and the NetBIOS options only while NetBIOS is enabled
        obj["netbios_enable"] = "yes" if params["netbios_enable"] else ""
        if params["netbios_enable"]:
            obj["netbios_ntype"] = OPENVPN_NETBIOS_NODE_TYPES[params["netbios_ntype"] or "none"]
            obj["netbios_scope"] = params["netbios_scope"] or ""
            # Both servers of a list when one is set, as the page does when its checkbox is ticked
            for servers in ("wins_server", "nbdd_server"):
                if params[servers + "1"] or params[servers + "2"]:
                    obj[servers + "1"] = params[servers + "1"] or ""
                    obj[servers + "2"] = params[servers + "2"] or ""

    def _validate_params(self):
        """do some extra checks on input parameters"""
        # A key given as text is encoded below. Ansible hides it only as the task gives it: leave the module arguments as they are.
        params = self.params = dict(self.params)

        # check name
        self.pfsense.validate_string(params["name"], "openvpn")

        if params["state"] == "absent":
            return True

        # tls is not valid for p2p_shared_key
        if params["mode"] == "p2p_shared_key" and params["tls"] is not None:
            self.module.fail_json(msg="tls parameter is not valied with p2p_shared_key mode.")

        # The web GUI shows the Duplicate Connection Limit with Duplicate Connection only, and openvpn.inc only uses it then
        if params["connlimit"] is not None:
            if not params["duplicate_cn"]:
                self.module.fail_json(msg="connlimit requires duplicate_cn.")
            if params["connlimit"] < 0:
                self.module.fail_json(msg="connlimit must be 0 or more.")

        # The web GUI shows the NetBIOS options when NetBIOS is enabled only
        netbios_options = [param for param in OPENVPN_NETBIOS_FIELDS if params[param]]
        if netbios_options and not params["netbios_enable"]:
            self.module.fail_json(msg="{0} requires netbios_enable.".format(", ".join(netbios_options)))
        for param in OPENVPN_NETBIOS_SERVERS:
            if params[param] and not self.pfsense.is_ipv4_address(params[param]) and not self.pfsense.is_ipv6_address(params[param]):
                self.module.fail_json(msg="{0} must be an IP address.".format(param))

        # check tunnel_networks - can be network alias or non-strict IP CIDR network
        self.pfsense.validate_openvpn_tunnel_network(params.get("tunnel_network"), "ipv4")
        self.pfsense.validate_openvpn_tunnel_network(params.get("tunnel_networkv6"), "ipv6")

        # Check auth servers
        if len(params["authmode"]) > 0:
            system = self.pfsense.get_element("system")
            for authsrv in params["authmode"]:
                if authsrv != "Local Database" and len(system.findall("authserver[name='{0}']".format(authsrv))) == 0:
                    self.module.fail_json(msg="Cannot find authentication server {0}.".format(authsrv))

        # validate key
        for param in ["shared_key", "tls"]:
            if params[param] is not None:
                key = params[param]
                if key == "generate":
                    # generate during _find_target (after _params_to_obj) - for just generate if not exists
                    pass
                elif re.search("^-----BEGIN OpenVPN Static key V1-----.*-----END OpenVPN Static key V1-----$", key, flags=re.MULTILINE | re.DOTALL):
                    key = key.encode().replace(WINDOWS_LINE_ENDING, UNIX_LINE_ENDING)  # Normalize existing CRLF to LF
                    key = key.replace(UNIX_LINE_ENDING, WINDOWS_LINE_ENDING)  # Convert all LF to CRLF
                    params[param] = base64.b64encode(key).decode()
                else:
                    key_decoded = base64.b64decode(key.encode()).decode()
                    if not re.search(
                        "^-----BEGIN OpenVPN Static key V1-----.*-----END OpenVPN Static key V1-----$", key_decoded, flags=re.MULTILINE | re.DOTALL
                    ):
                        self.module.fail_json(msg="Could not recognize {0} key format".format(param))

    def _openvpn_port_used(self, protocol, interface, port, vpnid=0):
        for elt in self.root_elt.findall("*[local_port]"):
            # An empty <disable/> element is falsy: test that it exists
            if elt.find("disable") is not None:
                continue

            this_vpnid = int(elt.find("vpnid").text)
            if this_vpnid == int(vpnid):
                continue

            this_interface = elt.find("interface").text
            this_protocol = elt.find("protocol").text
            # (TCP|UDP)(4|6) does not conflict unless interface is any
            if (
                (this_interface != "any" and interface != "any")
                and (len(protocol) == 4)
                and (len(this_protocol) == 4)
                and (this_protocol[0:3] == protocol[0:3])
                and (this_protocol[3] != protocol[3])
            ):
                continue

            this_port_text = elt.find("local_port").text
            if this_port_text is None:
                continue

            this_port = int(this_port_text)
            if this_port == port and (this_protocol[0:3] == protocol[0:3]) and (this_interface == interface or this_interface == "any" or interface == "any"):
                self.module.fail_json(msg="The specified local_port ({0}) is in use by vpn ID {1}".format(port, this_vpnid))

    def _nextvpnid(self):
        """find next available vpnid"""
        vpnid = 1
        while len(self.root_elt.findall("*[vpnid='{0}']".format(vpnid))) != 0:
            vpnid += 1
        return str(vpnid)

    ##############################
    # XML processing
    #
    def _find_openvpn_server(self, value, field="description"):
        """return openvpn-server element"""
        i = 0
        for elt in self.root_elt.findall("openvpn-server"):
            field_elt = elt.find(field)
            if field_elt is not None and field_elt.text == value:
                return (elt, i)
            i += 1
        return (None, -1)

    def _find_last_openvpn_idx(self):
        i = 0
        for elt in self.root_elt.findall("openvpn-server"):
            i += 1
        return i

    def _get_params_to_remove(self):
        """returns the list of params to remove if they are not set"""
        params_to_remove = []
        for param in ["disable", "push_register_dns", "remote_cert_tls"]:
            if not self.params[param]:
                params_to_remove.append(param)
        if self.params["duplicate_cn"] is False:
            params_to_remove.append("duplicate_cn")
        if self.params["netbios_enable"] is not None:
            params_to_remove.extend(OPENVPN_NETBIOS_FIELDS)
        # The web GUI stopped storing the hardware crypto engine with pfSense CE 2.8.0 and Plus 24.03, and openvpn.inc no longer reads it
        if self.pfsense.is_version([2, 8, 0]) or self.pfsense.is_version([24, 3]):
            params_to_remove.append("engine")

        return params_to_remove

    def _copy_and_update_target(self):
        """update the XML target_elt"""
        (before, changed) = super(PFSenseOpenVPNServerModule, self)._copy_and_update_target()

        # Check if local port is used
        self._openvpn_port_used(self.params["protocol"], self.obj["interface"], self.params["local_port"], before["vpnid"])

        if not changed:
            self.diff["after"] = self.obj

        self.result["vpnid"] = int(before["vpnid"])
        return (before, changed)

    def _create_target(self):
        """create the XML target_elt"""
        # Check if local port is used
        self._openvpn_port_used(self.params["protocol"], self.obj["interface"], self.params["local_port"])
        target_elt = self.pfsense.new_element("openvpn-server")
        self.obj["vpnid"] = self._nextvpnid()
        self.result["vpnid"] = int(self.obj["vpnid"])
        self.diff["before"] = ""
        self.diff["after"] = self.obj
        self.result["changed"] = True
        self.idx = self._find_last_openvpn_idx()
        return target_elt

    def _find_target(self):
        """find the XML target_elt"""
        (target_elt, self.idx) = self._find_openvpn_server(self.obj["description"])
        # Moved off a virtual IP: clear the address it was bound to
        if self.params["state"] == "present" and target_elt is not None and "ipaddr" not in self.obj and target_elt.findtext("ipaddr"):
            self.obj["ipaddr"] = ""
        if self.params["state"] == "present" and target_elt is not None and self.params["disable"]:
            if target_elt.find("disable") is not None:
                # pfSense only tests that disable is set: keep the value of the web GUI or of an earlier version
                self.obj["disable"] = target_elt.findtext("disable")
            elif self.pfsense.interfaces.findall("*[if='ovpns{0}']".format(target_elt.findtext("vpnid"))):
                self.module.fail_json(
                    msg="Cannot disable the OpenVPN instance while the interface ovpns{0} is assigned. Remove the interface assignment first.".format(
                        target_elt.findtext("vpnid")
                    )
                )
        for param in ["shared_key", "tls"]:
            current_elt = self.pfsense.get_element(param, target_elt)
            if self.params[param] == "generate":
                if current_elt is None:
                    (dummy, key, stderr) = self.module.run_command("/usr/local/sbin/openvpn --genkey secret /dev/stdout")
                    if stderr != "":
                        self.module.fail_json(msg='generate for "{0}" secret key: {1}'.format(param, stderr))
                    self.obj[param] = base64.b64encode(key.encode()).decode()
                    self.result[param] = self.obj[param]
                else:
                    self.obj[param] = current_elt.text
        return target_elt

    ##############################
    # run
    #
    def _pre_remove_target_elt(self):
        """processing before removing elt"""
        self.diff["before"] = self.pfsense.element_to_dict(self.target_elt)

        if len(self.pfsense.interfaces.findall("*[if='ovpns{0}']".format(self.diff["before"]["vpnid"]))) > 0:
            self.module.fail_json(
                msg="Cannot delete the OpenVPN instance while the interface ovpns{0} is assigned. Remove the interface assignment first.".format(
                    self.diff["before"]["vpnid"]
                )
            )

        self.result["vpnid"] = int(self.diff["before"]["vpnid"])

    def _run_post(self):
        # Ansible hides only the keys given to the task, as given. The diff holds the stored keys, base64 encoded.
        for side in ("before", "after"):
            snapshot = self.diff[side]
            if isinstance(snapshot, dict):
                self.diff[side] = {key: REDACTED if key in ("shared_key", "tls") and value else value for key, value in snapshot.items()}

    def _update(self):
        """make the target pfsense reload"""
        if self.params["state"] == "present":
            return self.pfsense.phpshell(OPENVPN_SERVER_PHP_COMMAND_SET.format(idx=self.idx))
        else:
            return self.pfsense.phpshell(OPENVPN_SERVER_PHP_COMMAND_DEL.format(vpnid=self.result["vpnid"]))

    ##############################
    # Logging
    #
    def _get_obj_name(self):
        """return obj's name"""
        return "'" + self.obj["description"] + "'"

    def _log_fields(self, before=None):
        """generate pseudo-CLI command fields parameters to create an obj"""
        values = ""
        if before is None:
            values += self.format_cli_field(self.obj, "description")
        else:
            values += self.format_updated_cli_field(self.obj, before, "description", add_comma=(values))
        return values
