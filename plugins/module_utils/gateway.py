# -*- coding: utf-8 -*-

# Copyright: (c) 2018, Frederic Bor <frederic.bor@wanadoo.fr>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type
from ansible_collections.pfsensible.core.plugins.module_utils.module_base import PFSenseModuleBase
from ipaddress import ip_address, ip_network

GATEWAY_ARGUMENT_SPEC = dict(
    state=dict(default="present", choices=["present", "absent"]),
    name=dict(required=True, type="str"),
    interface=dict(required=False, type="str"),
    ipprotocol=dict(default="inet", choices=["inet", "inet6"]),
    gateway=dict(required=False, type="str"),
    descr=dict(default="", type="str"),
    disabled=dict(default=False, type="bool"),
    monitor=dict(required=False, type="str"),
    monitor_disable=dict(default=False, type="bool"),
    action_disable=dict(default=False, type="bool"),
    force_down=dict(default=False, type="bool"),
    weight=dict(default=1, required=False, type="int"),
    latencylow=dict(required=False, type="int"),
    latencyhigh=dict(required=False, type="int"),
    losslow=dict(required=False, type="int"),
    losshigh=dict(required=False, type="int"),
    interval=dict(required=False, type="int"),
    loss_interval=dict(required=False, type="int"),
    time_period=dict(required=False, type="int"),
    alert_interval=dict(required=False, type="int"),
    data_payload=dict(required=False, type="int"),
    nonlocalgateway=dict(default=False, type="bool"),
    # $gateway_state_kill_modes in gwlb.inc
    gw_down_kill_states=dict(required=False, type="str", choices=["", "none", "down"]),
    dpinger_dont_add_static_route=dict(required=False, type="bool"),
)

# The monitoring defaults of pfSense (return_dpinger_defaults() in gwlb.inc)
DPINGER_DEFAULTS = dict(
    latencylow=200,
    latencyhigh=500,
    losslow=10,
    losshigh=20,
    interval=500,
    loss_interval=2000,
    time_period=60000,
    alert_interval=1000,
)

GATEWAY_REQUIRED_IF = [
    ["state", "present", ["interface", "gateway", "weight"]],
]


class PFSenseGatewayModule(PFSenseModuleBase):
    """module managing pfsense gateways"""

    @staticmethod
    def get_argument_spec():
        """return argument spec"""
        return GATEWAY_ARGUMENT_SPEC

    ##############################
    # init
    #
    def __init__(self, module, pfsense=None, interface_elt=None):
        super(PFSenseGatewayModule, self).__init__(module, pfsense, root="gateways", create_root=True, node="gateway_item", key="name")
        self.name = "pfsense_gateway"
        self.pfsense.gateways = self.root_elt
        # An interface task manages the gateway address and leaves other settings to this module.
        self.interface_elt = interface_elt
        self.dynamic = False

    ##############################
    # params processing
    #
    def _check_gateway_groups(self):
        """check if gateway is in use in gateway groups"""
        for elt in self.root_elt:
            if (elt.tag == "defaultgw4" or elt.tag == "defaultgw6") and (elt.text is not None and elt.text == self.params["name"]):
                return False

            if elt.tag != "gateway_group":
                continue

            items = elt.findall(".//item")
            for item in items:
                fields = item.text.split("|")
                if fields and fields[0] == self.params["name"]:
                    return False

        return True

    def _check_routes(self):
        """check if gateway is in use in static routes"""
        routes = self.pfsense.get_element("staticroutes")
        if routes is None:
            return True

        for elt in routes:
            if elt.find("gateway").text == self.params["name"]:
                return False

        return True

    def _check_subnet(self, interface_elt):
        """check if addr lies into interface subnets"""
        addr = ip_address(self.params["gateway"])
        if addr.version == 6 and addr.is_link_local:
            return

        def _check_vips():
            virtualips = self.pfsense.get_element("virtualip")
            if virtualips is None:
                return False

            for vip_elt in virtualips:
                if vip_elt.findtext("interface") != interface_elt.tag or vip_elt.findtext("mode") != "other" or vip_elt.findtext("type") != "network":
                    continue

                subnet = ip_network("{0}/{1}".format(vip_elt.find("subnet").text, vip_elt.find("subnet_bits").text), strict=False)
                if addr in subnet:
                    return True
            return False

        address, prefix = self._interface_address(interface_elt, addr.version)
        try:
            subnet = ip_network(f"{address}/{prefix}", strict=False)
            if subnet.version != addr.version:
                raise ValueError
            if self.params["nonlocalgateway"] or addr in subnet or _check_vips():
                return
        except ValueError:
            self.module.fail_json(msg=f"Cannot add IPv{addr.version} Gateway Address because no IPv{addr.version} address could be found on the interface.")

        self.module.fail_json(msg="The gateway address {0} does not lie within one of the chosen interface's subnets.".format(self.params["gateway"]))

    def _interface_address(self, interface_elt, version):
        """Get the address and prefix used to validate a gateway."""
        if version == 4:
            address = interface_elt.findtext("ipaddr")
            prefix = interface_elt.findtext("subnet")
            dynamic_modes = ("dhcp", "pppoe", "pptp", "l2tp", "ppp")
            address_function, subnet_function = "get_interface_ip", "get_interface_subnet"
        else:
            address = interface_elt.findtext("ipaddrv6")
            prefix = interface_elt.findtext("subnetv6")
            dynamic_modes = ("slaac", "dhcp6", "6rd", "6to4", "track6")
            address_function, subnet_function = "get_interface_ipv6", "get_interface_subnetv6"

        if address in dynamic_modes:
            # The GUI validates against the live address and prefix for these modes.
            interface = interface_elt.tag.replace("\\", "\\\\").replace("'", "\\'")
            address, prefix = self.pfsense.php(
                "require_once('/etc/inc/interfaces.inc');"
                f"$interface = '{interface}';"
                f"echo json_encode([{address_function}($interface), {subnet_function}($interface)]);"
            )

        return address, prefix

    def _params_to_obj(self):
        """return a dict from module params"""
        params = self.params

        obj = dict()

        obj["name"] = params["name"]
        if params["state"] == "present":
            interface_elt = self.interface_elt
            if interface_elt is None:
                obj["interface"] = self.pfsense.parse_interface(params["interface"])
                interface_elt = self.pfsense.get_interface_elt(obj["interface"])
            else:
                obj["interface"] = interface_elt.tag
            self._get_ansible_param(obj, "ipprotocol")
            self._get_ansible_param(obj, "gateway")

            if not self.dynamic:
                if interface_elt is None:
                    self.module.fail_json(msg="A gateway requires an assigned interface.")
                self._check_subnet(interface_elt)
            elif self.target_elt.findtext("interface") != obj["interface"]:
                self.module.fail_json(msg="The gateway use 'dynamic' as a target. You can not change the interface")
            elif self.target_elt.findtext("ipprotocol") != params["ipprotocol"]:
                self.module.fail_json(msg="The gateway use 'dynamic' as a target. You can not change ipprotocol")

            if self.interface_elt is not None and self.target_elt is not None:
                return obj

            self._get_ansible_param(obj, "descr")
            self._get_ansible_param(obj, "monitor")
            self._get_ansible_param(obj, "weight")
            self._get_ansible_param(obj, "latencylow")
            self._get_ansible_param(obj, "latencyhigh")
            self._get_ansible_param(obj, "losslow")
            self._get_ansible_param(obj, "losshigh")
            self._get_ansible_param(obj, "interval")
            self._get_ansible_param(obj, "loss_interval")
            self._get_ansible_param(obj, "time_period")
            self._get_ansible_param(obj, "alert_interval")
            self._get_ansible_param(obj, "data_payload")

            self._get_ansible_param_bool(obj, "disabled", value=None)
            self._get_ansible_param_bool(obj, "monitor_disable", value=None)
            self._get_ansible_param_bool(obj, "action_disable", value=None)
            self._get_ansible_param_bool(obj, "force_down", value=None)
            self._get_ansible_param_bool(obj, "nonlocalgateway", value=None)
            # Unlike the boxes above, an unset option keeps the stored value.
            self._get_ansible_param_bool(obj, "dpinger_dont_add_static_route", value=None)
            self._get_ansible_param(obj, "gw_down_kill_states")
            if self.target_elt is None and "gw_down_kill_states" not in obj:
                # The GUI always stores it, empty for the global setting.
                obj["gw_down_kill_states"] = ""

        return obj

    def _validate_params(self):
        """do some extra checks on input parameters"""
        params = self.params

        self.target_elt = self.pfsense.find_gateway_elt(params["name"], dhcp=True, vti=True)
        self.dynamic = self.target_elt is not None and self.target_elt.findtext("gateway") == "dynamic"
        if self.interface_elt is not None and self.target_elt is not None:
            if self.target_elt.findtext("interface") != self.interface_elt.tag or self.target_elt.findtext("ipprotocol") != params["ipprotocol"]:
                self.module.fail_json(msg="Gateway {0} already belongs to another interface or address family.".format(params["name"]))

        if params["state"] == "present":
            # check weight
            if params.get("weight") is not None and (params["weight"] < 1 or params["weight"] > 30):
                self.module.fail_json(msg="weight must be between 1 and 30")

            # check loss thresholds
            for param in ["losslow", "losshigh"]:
                if params.get(param) is not None and (params[param] < 1 or params[param] > 100):
                    self.module.fail_json(msg=f"{param} must be between 1 and 100")

            # check latency thresholds and probe timings
            for param in ["latencylow", "latencyhigh", "interval", "loss_interval", "time_period", "alert_interval"]:
                if params.get(param) is not None and params[param] < 1:
                    self.module.fail_json(msg=f"{param} must be greater than 0")
            if params.get("data_payload") is not None and params["data_payload"] < 0:
                self.module.fail_json(msg="data_payload must be 0 or greater")
            self._check_monitoring_settings()

            if self.dynamic:
                if params["gateway"] != "dynamic":
                    self.module.fail_json(msg="The gateway use 'dynamic' as a target. This is read-only, so you must set gateway as dynamic too")
            else:
                self.pfsense.check_ip_address(params["gateway"], params["ipprotocol"], "gateway", fail_ifnotip=True)
                if params.get("monitor") is not None and params["monitor"] != "":
                    self.pfsense.check_ip_address(params["monitor"], params["ipprotocol"], "monitor", fail_ifnotip=True)
                self._check_addresses()

            self.pfsense.check_name(params["name"], "gateway")

        else:
            if self.dynamic:
                self.module.fail_json(msg="The gateway use 'dynamic' as a target. You can not delete it")
            if not self._check_gateway_groups() or not self._check_routes():
                self.module.fail_json(msg="The gateway is still in use. You can not delete it")

    def _check_addresses(self):
        """refuse a gateway or monitor address that another gateway uses, as validate_gateway() does"""

        def same_address(addr1, addr2):
            try:
                return ip_address(addr1) == ip_address(addr2)
            except ValueError:
                return False

        for gw_elt in self.root_elt.findall("gateway_item"):
            name = gw_elt.findtext("name")
            if name == self.params["name"]:
                continue

            if same_address(gw_elt.findtext("gateway"), self.params["gateway"]):
                self.module.fail_json(msg='The gateway IP address "{0}" already exists on gateway "{1}".'.format(self.params["gateway"], name))

            # without a monitor address, a gateway monitors its own address, unless monitoring is disabled
            monitor = gw_elt.findtext("monitor")
            if not monitor and gw_elt.find("monitor_disable") is None:
                monitor = gw_elt.findtext("gateway")
            if self.params.get("monitor") and same_address(monitor, self.params["monitor"]):
                msg = 'The monitor IP address "{0}" is already in use on gateway "{1}". A different monitor IP must be chosen.'
                self.module.fail_json(msg=msg.format(self.params["monitor"], name))

    def _check_monitoring_settings(self):
        """check the thresholds and timings against each other, as the pfSense GUI does. Only the rules that
        involve an option set by the task are checked, so that values already stored do not block other changes"""
        set_params = [param for param in DPINGER_DEFAULTS if self.params.get(param) is not None]
        if not set_params:
            return

        # each value from the parameters, else from the gateway, else from the pfSense defaults
        values = dict()
        for param, default in DPINGER_DEFAULTS.items():
            current = self.target_elt.findtext(param) if self.target_elt is not None else None
            if self.params.get(param) is not None:
                values[param] = self.params[param]
            elif current is not None and current.isdigit():
                values[param] = int(current)
            else:
                values[param] = default

        rules = [
            (
                ["latencylow", "latencyhigh"],
                values["latencylow"] < values["latencyhigh"],
                "latencyhigh ({latencyhigh}) must be greater than latencylow ({latencylow})",
            ),
            (["losslow", "losshigh"], values["losslow"] < values["losshigh"], "losshigh ({losshigh}) must be greater than losslow ({losslow})"),
            (
                ["latencyhigh", "loss_interval"],
                values["latencyhigh"] <= values["loss_interval"],
                "loss_interval ({loss_interval}) must be greater than or equal to latencyhigh ({latencyhigh})",
            ),
            (
                ["interval", "loss_interval", "time_period"],
                values["interval"] * 2 + values["loss_interval"] < values["time_period"],
                "time_period ({time_period}) must be greater than twice interval ({interval}) plus loss_interval ({loss_interval})",
            ),
            (
                ["interval", "alert_interval"],
                values["interval"] <= values["alert_interval"],
                "alert_interval ({alert_interval}) must be greater than or equal to interval ({interval})",
            ),
        ]
        for params, valid, msg in rules:
            if not valid and any(param in set_params for param in params):
                self.module.fail_json(msg=msg.format(**values))

    ##############################
    # XML processing
    #
    def _get_params_to_remove(self):
        """returns the list of params to remove if they are not set"""
        if self.interface_elt is not None:
            return []
        params = ["disabled", "monitor", "monitor_disable", "action_disable", "force_down", "nonlocalgateway"]
        if self.params.get("dpinger_dont_add_static_route") is False:
            params.append("dpinger_dont_add_static_route")
        return params

    ##############################
    # run
    #
    @staticmethod
    def get_update_cmds():
        """build PHP commands to reload gateway settings"""
        return """
require_once("filter.inc");
$retval = 0;

$retval |= system_routing_configure();
$retval |= system_resolvconf_generate();
$retval |= filter_configure();
/* reconfigure our gateway monitor */
setup_gateways_monitor();
/* Dynamic DNS on gw groups may have changed */
send_event("service reload dyndnsall");

if ($retval != 0) exit(1);
clear_subsystem_dirty('staticroutes');
"""

    def _update(self):
        """make the target pfsense reload"""
        return self.pfsense.phpshell(self.get_update_cmds())

    ##############################
    # Logging
    #
    def _get_obj_name(self):
        """return obj's name"""
        return "'{0}'".format(self.obj["name"])

    def _log_fields(self, before=None):
        """generate pseudo-CLI command fields parameters to create an obj"""
        if before is not None and self.interface_elt is not None:
            return self.format_updated_cli_field(self.obj, before, "gateway", add_comma=False)

        values = ""
        if before is None:
            values += self.format_cli_field(self.params, "interface")
            values += self.format_cli_field(self.obj, "ipprotocol", default="inet")
            values += self.format_cli_field(self.obj, "gateway")
            values += self.format_cli_field(self.obj, "descr", default="")
            values += self.format_cli_field(self.params, "disabled", fvalue=self.fvalue_bool, default=False)
            values += self.format_cli_field(self.obj, "monitor")
            values += self.format_cli_field(self.params, "monitor_disable", fvalue=self.fvalue_bool, default=False)
            values += self.format_cli_field(self.params, "action_disable", fvalue=self.fvalue_bool, default=False)
            values += self.format_cli_field(self.params, "force_down", fvalue=self.fvalue_bool, default=False)
            values += self.format_cli_field(self.obj, "weight", default="1")
            values += self.format_cli_field(self.obj, "latencylow")
            values += self.format_cli_field(self.obj, "latencyhigh")
            values += self.format_cli_field(self.obj, "losslow")
            values += self.format_cli_field(self.obj, "losshigh")
            values += self.format_cli_field(self.obj, "interval")
            values += self.format_cli_field(self.obj, "loss_interval")
            values += self.format_cli_field(self.obj, "time_period")
            values += self.format_cli_field(self.obj, "alert_interval")
            values += self.format_cli_field(self.obj, "data_payload")
            values += self.format_cli_field(self.params, "nonlocalgateway", fvalue=self.fvalue_bool, default=False)
            values += self.format_cli_field(self.obj, "gw_down_kill_states", default="")
            values += self.format_cli_field(self.params, "dpinger_dont_add_static_route", fvalue=self.fvalue_bool, default=False)
        else:
            fbefore = dict()
            fbefore["interface"] = self.pfsense.get_interface_display_name(before["interface"])

            # a ticked box is an empty element: log it from its presence
            bools = ["disabled", "monitor_disable", "action_disable", "force_down", "nonlocalgateway", "dpinger_dont_add_static_route"]
            bools_after = dict((param, param in self.diff["after"]) for param in bools)
            bools_before = dict((param, param in before) for param in bools)

            values += self.format_updated_cli_field(self.params, fbefore, "interface", add_comma=(values))
            values += self.format_updated_cli_field(self.obj, before, "ipprotocol", default="inet", add_comma=(values))
            values += self.format_updated_cli_field(self.obj, before, "gateway", add_comma=(values))
            values += self.format_updated_cli_field(self.obj, before, "descr", default="", add_comma=(values))
            values += self.format_updated_cli_field(bools_after, bools_before, "disabled", fvalue=self.fvalue_bool, add_comma=(values))
            values += self.format_updated_cli_field(self.obj, before, "monitor", add_comma=(values))
            values += self.format_updated_cli_field(bools_after, bools_before, "monitor_disable", fvalue=self.fvalue_bool, add_comma=(values))
            values += self.format_updated_cli_field(bools_after, bools_before, "action_disable", fvalue=self.fvalue_bool, add_comma=(values))
            values += self.format_updated_cli_field(bools_after, bools_before, "force_down", fvalue=self.fvalue_bool, add_comma=(values))
            values += self.format_updated_cli_field(self.obj, before, "weight", default="1", add_comma=(values))
            # only when set: an unset option leaves the stored value as it is (configs from older pfSense versions,
            # like the test fixture, can also hold an empty interval)
            for param in ["latencylow", "latencyhigh", "losslow", "losshigh", "interval", "loss_interval", "time_period", "alert_interval", "data_payload"]:
                if param in self.obj:
                    values += self.format_updated_cli_field(self.obj, before, param, add_comma=(values))
            values += self.format_updated_cli_field(bools_after, bools_before, "nonlocalgateway", fvalue=self.fvalue_bool, add_comma=(values))
            if "gw_down_kill_states" in self.obj:
                values += self.format_updated_cli_field(self.obj, before, "gw_down_kill_states", add_comma=(values))
            values += self.format_updated_cli_field(bools_after, bools_before, "dpinger_dont_add_static_route", fvalue=self.fvalue_bool, add_comma=(values))

        return values
