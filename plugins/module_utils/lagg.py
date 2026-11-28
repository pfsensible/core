# -*- coding: utf-8 -*-

# Copyright: (c) 2025, Diogo Ferrario
# Copyright: (c) 2026, Romain Tiennot
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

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
        self.setup_lagg_cmds = ""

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
        """Check the identity of the LAGG."""
        if self.params["laggif"] is None and not self.params["descr"]:
            self.module.fail_json(msg="laggif or descr must be set to identify the LAGG.")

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
        obj["members"] = ",".join(sorted(params["members"], key=lambda port: ports.index(port) if port in ports else len(ports)))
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
        self.setup_lagg_cmds += self._cmd_create()

    def _copy_and_update_target(self):
        before_laggif = self.target_elt.find("laggif").text
        (before, changed) = super(PFSenseLaggModule, self)._copy_and_update_target()
        if changed:
            self.setup_lagg_cmds += "pfSense_interface_destroy('{}');\n".format(before_laggif)
            self.setup_lagg_cmds += self._cmd_create()
        return (before, changed)

    def _pre_remove_target_elt(self):
        super(PFSenseLaggModule, self)._pre_remove_target_elt()
        if self.pfsense.get_interface_by_port(self.obj["laggif"]) is not None:
            self.module.fail_json(msg="LAGG {} is in use therefore you can't delete it.".format(self.obj["laggif"]))
        self.setup_lagg_cmds += "pfSense_interface_destroy('{}');\n".format(self.obj["laggif"])

    def _cmd_create(self):
        cmd = "$lagg = array();\n"
        for field, value in self.obj.items():
            cmd += "$lagg['{0}'] = '{1}';\n".format(field, value)
        cmd += "$laggif = interface_lagg_configure($lagg);\n"
        cmd += "if (($laggif == NULL) || ($laggif != $lagg['laggif'])) {\n"
        cmd += "    pfSense_interface_destroy('{}');\n".format(self.obj["laggif"])
        cmd += "} else {\n"
        interface = self.pfsense.get_interface_by_port(self.obj["laggif"])
        if interface is not None:
            cmd += "    interface_configure('{}', true);\n".format(interface)
        cmd += "}\n"
        return cmd

    def get_update_cmds(self):
        cmd = 'require_once("filter.inc");\n'
        if self.setup_lagg_cmds:
            cmd += 'require_once("interfaces.inc");\n'
            cmd += self.setup_lagg_cmds
        cmd += "if (filter_configure() == 0) { clear_subsystem_dirty('filter'); }\n"
        return cmd

    def _update(self):
        return self.pfsense.phpshell(self.get_update_cmds())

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
