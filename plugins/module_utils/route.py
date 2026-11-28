# -*- coding: utf-8 -*-

# Copyright: (c) 2018, Frederic Bor <frederic.bor@wanadoo.fr>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type
from ansible_collections.pfsensible.core.plugins.module_utils.module_base import PFSenseModuleBase
from ipaddress import ip_network

ROUTE_ARGUMENT_SPEC = dict(
    state=dict(default="present", choices=["present", "absent"]),
    descr=dict(required=True, type="str"),
    gateway=dict(required=False, type="str"),
    network=dict(required=False, type="str"),
    disabled=dict(default=False, type="bool"),
    match_network=dict(default=False, type="bool"),
)

ROUTE_REQUIRED_IF = [
    ["state", "present", ["gateway", "network"]],
]


class PFSenseRouteModule(PFSenseModuleBase):
    """module managing pfsense routes"""

    @staticmethod
    def get_argument_spec():
        """return argument spec"""
        return ROUTE_ARGUMENT_SPEC

    ##############################
    # init
    #
    def __init__(self, module, pfsense=None):
        super(PFSenseRouteModule, self).__init__(module, pfsense)
        self.name = "pfsense_route"
        self.root_elt = self.pfsense.get_element("staticroutes")
        self.obj = dict()
        self.route_cmd = list()
        self.matched_name = None

        if self.root_elt is None:
            self.root_elt = self.pfsense.new_element("staticroutes")
            self.pfsense.root.append(self.root_elt)

    ##############################
    # params processing
    #
    def _expand_alias(self, networks):
        """return real addresses of alias"""
        ret = list()

        while len(networks) > 0:
            alias = networks.pop()
            if self.pfsense.is_ipv4_network(alias, strict=False):
                ret.append(alias)
            else:
                alias_elt = self.pfsense.find_alias(alias, aliastype="host")
                if alias_elt is None:
                    alias_elt = self.pfsense.find_alias(alias, aliastype="network")
                networks += alias_elt.find("address").text.split(" ")

        return ret

    def _get_targets(self, network):
        """return the networks a route to network covers, with the aliases expanded, as get_staticroutes() does"""
        targets = set()
        pending = [network] if network else []
        expanded = set()
        while pending:
            value = pending.pop()
            try:
                targets.add(ip_network(value, strict=False))
                continue
            except ValueError:
                pass

            if value in expanded:
                continue
            expanded.add(value)
            alias_elt = self.pfsense.find_alias(value, aliastype="host")
            if alias_elt is None:
                alias_elt = self.pfsense.find_alias(value, aliastype="network")
            if alias_elt is not None:
                pending += (alias_elt.findtext("address") or "").split()

        return targets

    def _check_overlaps(self, target_elt):
        """refuse a route to networks another route already has, as system_routes_edit.php does. As there, the
        networks the route already has are left out, so that a route saved before can be saved again"""
        if self.params["disabled"]:
            return

        old_targets = self._get_targets(target_elt.findtext("network")) if target_elt is not None else set()
        current_targets = set()
        for route_elt in self.root_elt:
            if route_elt is not target_elt:
                current_targets |= self._get_targets(route_elt.findtext("network"))

        overlaps = self._get_targets(self.params["network"]) & (current_targets - old_targets)
        if overlaps:
            self.module.fail_json(msg="A route to these destination networks already exists: {0}".format(", ".join(sorted(str(net) for net in overlaps))))

    def _params_to_obj(self):
        """return a dict from module params"""
        params = self.params

        obj = dict()
        self.obj = obj

        obj["descr"] = params["descr"]
        target_elt = self._find_target()
        if params["state"] == "present":
            self._check_overlaps(target_elt)
            self._get_ansible_param(obj, "gateway")
            self._get_ansible_param(obj, "descr")
            self._get_ansible_param(obj, "network")

            self._get_ansible_param_bool(obj, "disabled")

        if target_elt is not None:
            old_network = target_elt.find("network").text
            if params["state"] == "absent" or old_network != params["network"]:
                networks = self._expand_alias([old_network])
                for network in networks:
                    if self.pfsense.is_ipv4_address(network):
                        network = network + "/32"
                    elif self.pfsense.is_ipv6_address(old_network):
                        network = network + "/128"

                    if self.pfsense.is_ipv4_network(network, False):
                        family = "-inet"
                    else:
                        family = "-inet6"

                    self.route_cmd.append("/sbin/route delete {0} {1}".format(family, network))

        return obj

    def _validate_params(self):
        """do some extra checks on input parameters"""
        params = self.params

        if params["state"] == "present":
            gw_elt = self.pfsense.find_gateway_elt(params["gateway"], dhcp=True, vti=True)
            if gw_elt is None:
                self.module.fail_json(msg="The gateway {0} does not exist".format(params["gateway"]))

            if (
                self.pfsense.is_ipv4_address(params["network"])
                and gw_elt.find("ipprotocol").text == "inet6"
                or self.pfsense.is_ipv6_address(params["network"])
                and gw_elt.find("ipprotocol").text == "inet"
            ):
                msg = 'The gateway "{0}" is a different Address Family than network "{1}".'.format(gw_elt.find("gateway").text, params["network"])
                self.module.fail_json(msg=msg)

            if (
                not self.pfsense.is_ip_network(params["network"], False)
                and self.pfsense.find_alias(params["network"], aliastype="host") is None
                and self.pfsense.find_alias(params["network"], aliastype="network") is None
            ):
                self.module.fail_json(msg="A valid IPv4 or IPv6 destination network or alias must be specified.")

    ##############################
    # XML processing
    #
    def _create_target(self):
        """create the XML target_elt"""
        return self.pfsense.new_element("route")

    def _find_target(self):
        """find the XML target_elt"""
        self.matched_name = None
        for route_elt in self.root_elt:
            if route_elt.findtext("descr") == self.obj["descr"]:
                return route_elt

        if not self.params["match_network"] or self.params["network"] is None:
            return None

        # no route has the description: the route to the network, if there is one
        targets = self._get_targets(self.params["network"])
        if not targets:
            return None
        found = [route_elt for route_elt in self.root_elt if self._get_targets(route_elt.findtext("network")) == targets]
        if len(found) > 1:
            self.module.fail_json(msg="Found multiple routes to {0}.".format(self.params["network"]))
        if not found:
            return None

        # the commands name the route as it was found: by its description, else by its network
        self.matched_name = found[0].findtext("descr") or found[0].findtext("network")
        return found[0]

    @staticmethod
    def _get_params_to_remove():
        """returns the list of params to remove if they are not set"""
        return ["disabled"]

    ##############################
    # run
    #
    def _update(self):
        """make the target pfsense reload"""
        for cmd in self.route_cmd:
            self.module.run_command(cmd)

        return self.pfsense.phpshell("""
require_once("filter.inc");
$retval = 0;
if (file_exists("{$g['tmp_path']}/.system_routes.apply")) {
        $toapplylist = unserialize(file_get_contents("{$g['tmp_path']}/.system_routes.apply"));
        foreach ($toapplylist as $toapply)
                mwexec("{$toapply}");
        @unlink("{$g['tmp_path']}/.system_routes.apply");
}

$retval |= system_routing_configure();
$retval |= filter_configure();
/* reconfigure our gateway monitor */
setup_gateways_monitor();

if ($retval == 0) clear_subsystem_dirty('staticroutes');
""")

    ##############################
    # Logging
    #
    def _get_obj_name(self):
        """return obj's name"""
        if self.matched_name is not None:
            return "'{0}'".format(self.matched_name)
        return "'{0}'".format(self.obj["descr"])

    def _log_fields(self, before=None):
        """generate pseudo-CLI command fields parameters to create an obj"""
        values = ""
        if before is None:
            values += self.format_cli_field(self.obj, "network")
            values += self.format_cli_field(self.obj, "gateway")
            values += self.format_cli_field(self.params, "disabled", fvalue=self.fvalue_bool, default=False)
        else:
            values += self.format_updated_cli_field(self.obj, before, "descr", add_comma=(values))
            values += self.format_updated_cli_field(self.obj, before, "network", add_comma=(values))
            values += self.format_updated_cli_field(self.obj, before, "gateway", add_comma=(values))
            values += self.format_updated_cli_field(self.obj, before, "disabled", fvalue=self.fvalue_bool, default=False, add_comma=(values))

        return values
