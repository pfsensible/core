# -*- coding: utf-8 -*-

# Copyright: (c) 2018, Orion Poplawski <orion@nwra.com>
# Copyright: (c) 2018, Frederic Bor <frederic.bor@wanadoo.fr>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type
from ansible_collections.pfsensible.core.plugins.module_utils.module_base import PFSenseModuleBase

NAT_RULE_SEPARATOR_ARGUMENT_SPEC = dict(
    name=dict(required=True, type="str"),
    state=dict(default="present", choices=["present", "absent"]),
    color=dict(default="info", required=False, choices=["info", "warning", "danger", "success"]),
    after=dict(default=None, required=False, type="str"),
    before=dict(default=None, required=False, type="str"),
)

RULE_SEPARATOR_ARGUMENT_SPEC = dict(
    NAT_RULE_SEPARATOR_ARGUMENT_SPEC,
    interface=dict(required=False, type="str"),
    floating=dict(required=False, type="bool"),
)

RULE_SEPARATOR_REQUIRED_ONE_OF = [["interface", "floating"]]
RULE_SEPARATOR_MUTUALLY_EXCLUSIVE = [["interface", "floating"]]


class PFSenseRuleSeparatorBase(PFSenseModuleBase):
    """Manage a list of pfSense separators with numbered XML tags."""

    ##############################
    # params processing
    #
    def _separator_fields(self, obj):
        """Add the color and row fields for a separator that should be present."""
        if self.params["state"] == "present":
            obj["color"] = "bg-" + self.params["color"]
            obj["row"] = "fr" + str(self._get_expected_separator_position())
        return obj

    ##############################
    # XML processing
    #
    def _create_target(self):
        """Create the XML element for a new separator."""
        return self.pfsense.new_element("sep")

    def _copy_and_add_target(self):
        """Populate and append the separator, then number its XML tag."""
        super()._copy_and_add_target()
        self._recompute_separators_tag()

    def _find_target(self):
        """Find an existing separator by its display text."""
        if self.root_elt is not None:
            for separator_elt in self.root_elt:
                if separator_elt.findtext("text") == self.params["name"]:
                    return separator_elt
        return None

    def _get_expected_separator_position(self):
        """Resolve the requested row, keeping the current row or defaulting to the bottom."""
        after = self.params.get("after")
        before = self.params.get("before")
        if before == "bottom":
            return self._get_rules_count()
        if after == "top":
            return 0
        if after is not None:
            return self._get_rule_position(after) + 1
        if before is not None:
            return self._get_rule_position(before)
        self.target_elt = self._find_target()
        if self.target_elt is not None:
            return int(self.target_elt.findtext("row")[2:])
        return self._get_rules_count()

    def _get_rules_count(self):
        """Count the rules displayed in the separator's list."""
        raise NotImplementedError()

    def _get_rule_position(self, descr):
        """Return the displayed position of the named rule."""
        raise NotImplementedError()

    def _post_remove_target_elt(self):
        """Renumber the remaining separators after deletion."""
        self._recompute_separators_tag()

    def _recompute_separators_tag(self):
        """Assign sequential XML tags starting with sep0."""
        for index, separator_elt in enumerate(self.root_elt):
            separator_elt.tag = f"sep{index}"

    ##############################
    # Logging
    #
    def _log_fields(self, before=None):
        """Generate the color and placement fields for the pseudo-CLI command."""
        values = ""
        for field in ("color", "after", "before"):
            values += self.format_cli_field(self.params, field, add_comma=before is None or bool(values))
        return values


class PFSenseRuleSeparatorModule(PFSenseRuleSeparatorBase):
    """Manage firewall rule separators for an interface or the floating tab."""

    @staticmethod
    def get_argument_spec():
        """Return the firewall rule separator argument spec."""
        return RULE_SEPARATOR_ARGUMENT_SPEC

    ##############################
    # init
    #
    def __init__(self, module, pfsense=None):
        super().__init__(module, pfsense, name="pfsense_rule_separator", key="text")
        # Override for use with aggregate
        self.argument_spec = RULE_SEPARATOR_ARGUMENT_SPEC
        self.separators = self.pfsense.get_element("separator", root_elt=self.pfsense.rules, create_node=True)
        self._interface_name = None
        self._interface = None
        self._floating = None

    ##############################
    # params processing
    #
    def _params_to_obj(self):
        """Select the interface or floating tab and convert the separator parameters."""
        self._floating = self.params.get("floating")
        if self._floating:
            self._interface_name = "floating"
            self._interface = "floatingrules"
        else:
            self._interface_name = self.params["interface"].lower()
            self._interface = self.pfsense.parse_interface(self.params["interface"]).lower()

        self.root_elt = self.pfsense.get_element(self._interface, root_elt=self.separators, create_node=True)
        return self._separator_fields({"text": self.params["name"], "if": self._interface})

    ##############################
    # XML processing
    #
    def _get_rules_count(self):
        """Count the rules for the selected interface or floating tab."""
        return self.pfsense.get_interface_rules_count(self._interface, self._floating)

    def _get_rule_position(self, descr):
        """Find the named rule's position on the selected interface or floating tab."""
        position = self.pfsense.get_rule_position(descr, self._interface, self._floating)
        if position is None:
            self.module.fail_json(msg="Failed to find rule=%s interface=%s" % (descr, self._interface_name))
        return position

    ##############################
    # run
    #
    def _update(self):
        """Reload the firewall configuration after changing a separator."""
        return self.pfsense.phpshell("""require_once("filter.inc");
if (filter_configure() != 0) exit(1);
clear_subsystem_dirty('filter');""")

    ##############################
    # Logging
    #
    def _get_obj_name(self):
        """Return the separator name and its interface or floating tab for logging."""
        return f"{super()._get_obj_name()} on '{self._interface_name}'"


class PFSenseNatRuleSeparatorModule(PFSenseRuleSeparatorBase):
    """Manage separators on the NAT Port Forward tab."""

    @staticmethod
    def get_argument_spec():
        """Return the NAT rule separator argument spec."""
        return NAT_RULE_SEPARATOR_ARGUMENT_SPEC

    def __init__(self, module, pfsense=None):
        super().__init__(module, pfsense, name="pfsense_nat_rule_separator", key="text")

    def _params_to_obj(self):
        """Select the NAT separator list and convert the separator parameters."""
        self.root_elt = self.pfsense.get_element("nat/separator", create_node=self.params["state"] == "present")
        return self._separator_fields({"text": self.params["name"]})

    def _get_rules_count(self):
        """Count the port forward rules across all interfaces."""
        return len(self.pfsense.get_elements("nat/rule"))

    def _get_rule_position(self, descr):
        """Find the named port forward in the order shown by the WebGUI."""
        rules = self.pfsense.get_elements("nat/rule")
        descriptions = None
        if any(rule.findtext("force_category") for rule in rules):
            # Newer pfSense releases sort categorized rules before displaying the Port Forward tab.
            descriptions = self.pfsense.php("""
require_once("pfsense-utils.inc");
$descriptions = function_exists("get_anynat_rules_list")
    ? array_map(function ($rule) { return $rule["descr"] ?? null; }, get_anynat_rules_list("rdr"))
    : null;
echo json_encode($descriptions);
""")
        if descriptions is None:
            descriptions = [rule.findtext("descr") for rule in rules]
        positions = [index for index, description in enumerate(descriptions) if description == descr]
        if not positions:
            self.module.fail_json(msg=f"Failed to find NAT port forward rule={descr}")
        if len(positions) > 1:
            self.module.fail_json(msg=f"Found multiple NAT port forward rules with description {descr!r}")
        return positions[0]
