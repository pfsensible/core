# Copyright: (c) 2018, Frederic Bor <frederic.bor@wanadoo.fr>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args
from .test_pfsense_rule import TestPFSenseRuleModule


class TestPFSenseRuleMiscModule(TestPFSenseRuleModule):
    ##############
    # delete
    #
    def test_rule_delete(self):
        """test deleting a rule"""
        obj = dict(name="test_rule_3", source="any", destination="any", interface="wan", protocol="tcp")
        command = "delete rule 'test_rule_3' on 'wan'"
        self.do_module_test(obj, command=command, delete=True)

    ##############
    # misc
    #
    def test_check_mode(self):
        """test check mode"""
        obj = dict(name="one_rule", source="any", destination="any", interface="lan")
        with set_module_args(self.args_from_var(obj, _ansible_check_mode=True)):
            self.execute_module(changed=True)
            self.assertFalse(self.load_xml_result())

    def test_floating_interface_list(self):
        self.load_fixtures()
        args = dict(name="multiple interfaces", source="any", destination="any", interface=["lan", "vpn"], floating=True, direction="any")

        with set_module_args(self.args_from_var(args, _ansible_check_mode=True)):
            preview = self.changed(True)
        self.assertFalse(self.load_xml_result())
        self.phpshell.assert_not_called()

        with set_module_args(self.args_from_var(args)):
            result = self.changed(True)
        self.assertEqual(result["commands"], preview["commands"])
        self.assertTrue(self.load_xml_result())
        rule = self.assert_has_xml_tag("filter", dict(descr=args["name"], floating="yes"))
        self.assert_xml_elt_equal(rule, "interface", "lan,opt1")

        self.phpshell.reset_mock()
        for interface in (args["interface"], "lan,vpn"):
            with set_module_args(self.args_from_var(dict(args, interface=interface))):
                self.assertEqual(self.changed(False)["commands"], [])
        self.phpshell.assert_not_called()

    def test_interface_list_requires_floating(self):
        obj = dict(name="one_rule", source="any", destination="any", interface=["lan", "wan"])
        self.do_module_test(obj, failed=True, msg="interface must be a string or, for floating rules, a list of interface names")
