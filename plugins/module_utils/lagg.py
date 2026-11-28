# -*- coding: utf-8 -*-

# Copyright: (c) 2025, Diogo Ferrario
# Copyright: (c) 2026, Romain Tiennot
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from base64 import b64encode
import json
import re

from ansible_collections.pfsensible.core.plugins.module_utils.module_base import PFSenseModuleBase

# The protocols and hash algorithms offered by interfaces_lagg_edit.php ($lagg_hash_list comes from globals.inc).
LAGG_PROTOS = ["none", "lacp", "failover", "loadbalance", "roundrobin"]
LAGG_HASHES = ["l2,l3,l4", "l2", "l3", "l4", "l2,l3", "l3,l4", "l2,l4"]

LAGG_ARGUMENT_SPEC = dict(
    state=dict(default="present", choices=["present", "absent"]),
    laggif=dict(type="str"),
    descr=dict(type="str"),
    members=dict(type="list", elements="str"),
    proto=dict(type="str", choices=LAGG_PROTOS),
    failovermaster=dict(type="str"),
    lacptimeout=dict(type="str", choices=["slow", "fast"]),
    lagghash=dict(type="str", choices=LAGG_HASHES),
)

LAGG_REQUIRED_IF = [["state", "present", ["members", "proto"]]]

# FreeBSD refuses unit numbers with a leading zero.
LAGGIF_RE = re.compile(r"^lagg(0|[1-9][0-9]*)$")

# Options that only some protocols use. The webGUI stores them only with these protocols.
LAGG_PROTO_OPTIONS = dict(
    failovermaster=dict(protos=["failover"], default="auto"),
    lacptimeout=dict(protos=["lacp"], default="slow"),
    lagghash=dict(protos=["lacp", "loadbalance"], default="l2,l3,l4"),
)

# The webGUI offers the physical interfaces of get_interface_list() as members, in the order of the system.
# It creates a new LAGG without a name, so the system gives it the first free laggN.
GET_INTERFACES_PHP = """
require_once("/etc/inc/interfaces.inc");
echo json_encode(array("ports" => array_keys(get_interface_list()), "interfaces" => pfSense_interface_listget()));
"""

# Follow interfaces_lagg_edit.php on save and interfaces_lagg.php on delete.
APPLY_PHP = r"""
require_once("interfaces.inc");
$change = json_decode(base64_decode("%s"), true);
if (isset($change["remove"])) {
    $laggif = $change["remove"];
    if (does_interface_exist($laggif, true)) {
        pfSense_interface_destroy($laggif);
    }
    if (does_interface_exist($laggif, true)) {
        fwrite(STDERR, "Could not remove LAGG interface {$laggif}\n");
        exit(1);
    }
} else {
    $lagg = $change["configure"];
    $laggif = interface_lagg_configure($lagg);
    if ($laggif !== $lagg["laggif"] || !does_interface_exist($laggif, true)) {
        fwrite(STDERR, "Could not configure LAGG interface {$lagg['laggif']}\n");
        exit(1);
    }
    $confif = convert_real_interface_to_friendly_interface_name($laggif);
    if ($confif != "") {
        interface_configure($confif);
    }
    // reconfigure any VLANs with this lagg as their parent
    $vlans = function_exists("config_get_path") ? config_get_path("vlans/vlan", []) : ($config["vlans"]["vlan"] ?? []);
    foreach ($vlans as $vlan) {
        if ($vlan["if"] == $laggif) {
            interface_vlan_configure($vlan);
            $confif = convert_real_interface_to_friendly_interface_name($vlan["vlanif"]);
            if ($confif != "") {
                interface_configure($confif);
            }
        }
    }
}
"""


class PFSenseLaggModule(PFSenseModuleBase):
    """module managing pfSense LAGG interfaces"""

    @staticmethod
    def get_argument_spec():
        """return argument spec"""
        return LAGG_ARGUMENT_SPEC

    ##############################
    # init
    #
    def __init__(self, module, pfsense=None):
        super(PFSenseLaggModule, self).__init__(module, pfsense, name="pfsense_lagg", root="laggs", create_root=True, node="lagg", key="laggif")
        self.argument_spec = LAGG_ARGUMENT_SPEC
        self.system = None
        self.lagg_change = None

    ##############################
    # params processing
    #
    def _get_system_interfaces(self):
        """Return the physical interfaces and every interface of the system (read only)."""
        if self.system is None:
            self.system = self.pfsense.php(GET_INTERFACES_PHP)
        return self.system

    def _next_laggif(self):
        """Return the first laggN used neither by a configured LAGG nor by the system."""
        used = set(lagg.findtext("laggif") for lagg in self.root_elt.findall(self.node))
        used.update(self._get_system_interfaces()["interfaces"])
        unit = 0
        while "lagg{0}".format(unit) in used:
            unit += 1
        return "lagg{0}".format(unit)

    def _validate_params(self):
        """Check the parameters as interfaces_lagg_edit.php does."""
        params = self.params
        if params["laggif"] is not None and not LAGGIF_RE.match(params["laggif"]):
            self.module.fail_json(msg="laggif must be a LAGG interface name such as lagg0.")
        if params["laggif"] is None and not params["descr"]:
            self.module.fail_json(msg="laggif or descr must be set to identify the LAGG.")
        if params["state"] == "absent":
            return

        if not params["members"]:
            self.module.fail_json(msg="members must contain at least one interface.")
        for option, spec in LAGG_PROTO_OPTIONS.items():
            if params[option] is not None and params["proto"] not in spec["protos"]:
                self.module.fail_json(msg="{0} can only be set when proto is {1}.".format(option, " or ".join(spec["protos"])))
        if params["failovermaster"] not in (None, "auto") and params["failovermaster"] not in params["members"]:
            self.module.fail_json(msg="failovermaster must be auto or one of the members.")
        self._check_members()

    def _check_members(self):
        """Accept the free physical interfaces, which the page offers as members."""
        ports = self._get_system_interfaces()["ports"]
        # get_interface_list() leaves out the virtual interfaces by their name without its last digit, so it keeps
        # lagg10 and above. The page removes the configured LAGGs from the list.
        laggifs = [lagg.findtext("laggif") for lagg in self.root_elt.findall(self.node)]
        target = self._find_target()
        laggif = target.findtext("laggif") if target is not None else None
        for idx, member in enumerate(self.params["members"]):
            if member in self.params["members"][:idx]:
                self.module.fail_json(msg="{0} is listed more than once in members.".format(member))
            if member not in ports or member in laggifs:
                self.module.fail_json(msg="{0} is not a physical interface of this system.".format(member))
            # The page does not offer the interfaces assigned (even disabled) or members of another LAGG.
            # A LAGG also takes over the traffic of its members, so a VLAN, QinQ or PPP on a member would
            # stop working: the VLAN, QinQ and assignment pages refuse LAGG members for this reason.
            user = self._get_user(member, laggif)
            if user is not None:
                self.module.fail_json(msg="{0} cannot be a LAGG member because it is used by {1}.".format(member, user))

    def _get_user(self, ifname, laggif=None):
        """Return what uses ifname: an interface assignment, a LAGG other than laggif, a VLAN, a QinQ or a PPP."""
        interface = self.pfsense.get_interface_by_port(ifname)
        if interface is not None:
            return "interface {0}".format(self.pfsense.get_interface_display_name(interface))
        for lagg in self.root_elt.findall(self.node):
            if lagg.findtext("laggif") != laggif and ifname in lagg.findtext("members", "").split(","):
                return "LAGG {0}".format(lagg.findtext("laggif"))
        for vlan in self.pfsense.root.findall("vlans/vlan"):
            if vlan.findtext("if") == ifname:
                return "VLAN {0}".format(vlan.findtext("vlanif"))
        for qinq in self.pfsense.root.findall("qinqs/qinqentry"):
            if qinq.findtext("if") == ifname:
                return "QinQ {0}".format(qinq.findtext("vlanif"))
        for ppp in self.pfsense.root.findall("ppps/ppp"):
            if ifname in ppp.findtext("ports", "").split(","):
                return "PPP {0}".format(ppp.findtext("if"))
        return None

    def _params_to_obj(self):
        """Store the fields as interfaces_lagg_edit.php does, in the same order."""
        params = self.params
        self.target_elt = self._find_target()
        obj = dict()

        if params["state"] == "absent":
            if self.target_elt is not None:
                obj["laggif"] = self.target_elt.findtext("laggif")
            return obj

        ports = self._get_system_interfaces()["ports"]
        obj["members"] = ",".join(sorted(params["members"], key=ports.index))
        obj["descr"] = params["descr"] if params["descr"] is not None else ""
        if self.target_elt is not None:
            obj["laggif"] = self.target_elt.findtext("laggif")
        elif params["laggif"] is not None:
            obj["laggif"] = params["laggif"]
        else:
            obj["laggif"] = self._next_laggif()
        obj["proto"] = params["proto"]
        for option, spec in LAGG_PROTO_OPTIONS.items():
            if params["proto"] in spec["protos"]:
                obj[option] = params[option] if params[option] is not None else spec["default"]
        return obj

    ##############################
    # XML processing
    #
    def _find_target(self):
        """Find the LAGG by its interface, or by its description when laggif is omitted."""
        if self.params["laggif"] is not None:
            matches = [lagg for lagg in self.root_elt.findall(self.node) if lagg.findtext("laggif") == self.params["laggif"]]
        else:
            matches = [lagg for lagg in self.root_elt.findall(self.node) if lagg.findtext("descr") == self.params["descr"]]
            if len(matches) > 1:
                self.module.fail_json(msg="Found multiple LAGGs with description {0!r}. Set laggif to choose one.".format(self.params["descr"]))
        return matches[0] if matches else None

    def _get_params_to_remove(self):
        """The webGUI drops the options that the protocol does not use."""
        return list(LAGG_PROTO_OPTIONS)

    def _copy_and_add_target(self):
        super(PFSenseLaggModule, self)._copy_and_add_target()
        self.lagg_change = dict(configure=self.pfsense.element_to_dict(self.target_elt))

    @staticmethod
    def _applied_settings(lagg):
        """Return the settings of a stored LAGG as interface_lagg_configure() applies them."""
        applied = dict(lagg)
        # It does not apply the description.
        applied.pop("descr", None)
        # It applies an option only with the protocols that use it, and a missing option as its default value.
        for option, spec in LAGG_PROTO_OPTIONS.items():
            if lagg.get("proto") in spec["protos"]:
                applied[option] = lagg.get(option, spec["default"])
            else:
                applied.pop(option, None)
        return applied

    def _copy_and_update_target(self):
        (before, changed) = super(PFSenseLaggModule, self)._copy_and_update_target()
        # Recreating the LAGG when pfSense would apply it the same way would only stop its traffic for a moment.
        if self._applied_settings(before) != self._applied_settings(self.diff["after"]):
            self.lagg_change = dict(configure=self.pfsense.element_to_dict(self.target_elt))
        return (before, changed)

    def _pre_remove_target_elt(self):
        super(PFSenseLaggModule, self)._pre_remove_target_elt()
        # interfaces_lagg.php refuses to delete a LAGG assigned to an interface (even disabled) or used by a VLAN.
        # A QinQ or a PPP can use a LAGG too.
        user = self._get_user(self.obj["laggif"])
        if user is not None:
            self.module.fail_json(msg="LAGG {0} cannot be deleted because it is still being used by {1}.".format(self.obj["laggif"], user))
        self.lagg_change = dict(remove=self.obj["laggif"])

    def get_update_cmds(self):
        """Return the PHP code that applies the change."""
        return APPLY_PHP % b64encode(json.dumps(self.lagg_change).encode()).decode()

    def _update(self):
        if self.lagg_change is None:
            # Nothing that pfSense applies changed.
            return 0, "", ""
        rc, stdout, stderr = self.pfsense.phpshell(self.get_update_cmds(), debug=False)
        if rc != 0:
            self.module.fail_json(msg="LAGG configuration was saved, but pfSense could not apply it", changed=True, rc=rc, stdout=stdout, stderr=stderr)
        return rc, stdout, stderr

    ##############################
    # Logging
    #
    def _log_fields(self, before=None):
        """generate pseudo-CLI command fields parameters to create an obj"""
        values = ""
        fields = ["members", "descr", "proto"] + list(LAGG_PROTO_OPTIONS)
        if before is None:
            for field in fields:
                values += self.format_cli_field(self.obj, field)
        else:
            for field in fields:
                values += self.format_updated_cli_field(self.diff["after"], before, field, add_comma=(values))
        return values
