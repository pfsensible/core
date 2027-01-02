# Copyright: (c) 2018, Frederic Bor <frederic.bor@wanadoo.fr>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from xml.etree import ElementTree as ET

from ansible_collections.pfsensible.core.plugins.modules import pfsense_route
from ansible_collections.pfsensible.core.plugins.module_utils.route import PFSenseRouteModule
from .pfsense_module import TestPFSenseModule, set_module_args
from ansible_collections.community.internal_test_tools.tests.unit.compat.mock import patch


class TestPFSenseRouteModule(TestPFSenseModule):
    module = pfsense_route

    def __init__(self, *args, **kwargs):
        super(TestPFSenseRouteModule, self).__init__(*args, **kwargs)
        self.config_file = "pfsense_route_config.xml"
        self.pfmodule = PFSenseRouteModule

    def setUp(self):
        """mocking up"""

        super(TestPFSenseRouteModule, self).setUp()

        self.mock_run_command = patch("ansible.module_utils.basic.AnsibleModule.run_command")
        self.run_command = self.mock_run_command.start()
        self.run_command.return_value = (0, "", "")

    def tearDown(self):
        """mocking down"""
        super(TestPFSenseRouteModule, self).tearDown()

        self.run_command.stop()

    def check_target_elt(self, obj, target_elt):
        """test the xml definition"""

        self.check_param_bool(obj, target_elt, "disabled", value_true="yes")
        self.check_param_equal(obj, target_elt, "gateway")
        self.check_param_equal(obj, target_elt, "network")

    def get_target_elt(self, obj, absent=False, module_result=None):
        """get the generated xml definition"""
        root_elt = self.assert_find_xml_elt(self.xml_result, "staticroutes")

        for item in root_elt:
            name_elt = item.find("descr")
            if name_elt is not None and name_elt.text == obj["descr"]:
                return item

        return None

    ##############
    # tests
    #
    def test_route_create(self):
        """test"""
        obj = dict(descr="test_route", network="1.2.3.4/24", gateway="GW_LAN")
        command = "create route 'test_route', network='1.2.3.4/24', gateway='GW_LAN'"
        self.do_module_test(obj, command=command)

    def test_route_create_invalid_gw(self):
        """test"""
        obj = dict(descr="test_route", network="1.2.3.4/24", gateway="GW_INVALID")
        msg = "The gateway GW_INVALID does not exist"
        self.do_module_test(obj, msg=msg, failed=True)

    def test_route_create_invalid_ip(self):
        """test"""
        obj = dict(descr="test_route", network="2001::1", gateway="GW_LAN")
        msg = 'The gateway "192.168.1.1" is a different Address Family than network "2001::1".'
        self.do_module_test(obj, msg=msg, failed=True)

    def test_route_create_invalid_ip2(self):
        """test"""
        obj = dict(descr="test_route", network="1.2.3.4", gateway="GW_LAN_V6")
        msg = 'The gateway "2002::1" is a different Address Family than network "1.2.3.4".'
        self.do_module_test(obj, msg=msg, failed=True)

    def test_route_create_invalid_alias(self):
        """test"""
        obj = dict(descr="test_route", network="invalid_alias", gateway="GW_LAN")
        msg = "A valid IPv4 or IPv6 destination network or alias must be specified."
        self.do_module_test(obj, msg=msg, failed=True)

    def test_route_rejects_ipv6_network_with_ipv4_gateway(self):
        obj = dict(descr="test_route", network="2001:db8::/64", gateway="GW_LAN")
        msg = 'The gateway "192.168.1.1" is a different Address Family than network "2001:db8::/64".'
        self.do_module_test(obj, msg=msg, failed=True)

    def test_route_delete_ipv6_alias(self):
        self.add_route(network="v6_targets", gateway="GW_LAN_V6", descr="IPv6 route")
        config = ET.parse(self.tmp_file)
        alias = ET.SubElement(config.find("aliases"), "alias")
        for field, value in dict(name="v6_targets", type="network", address="2001:db8:1::1 2001:db8:2::/64").items():
            ET.SubElement(alias, field).text = value
        config.write(self.tmp_file, encoding="utf-8")
        with set_module_args(dict(descr="IPv6 route", state="absent", _ansible_check_mode=True)):
            self.changed(True)
        self.run_command.assert_not_called()
        with set_module_args(dict(descr="IPv6 route", state="absent")):
            self.changed(True)
            self.changed(False)
        self.run_command.assert_any_call("/sbin/route delete -inet6 2001:db8:1::1/128")
        self.run_command.assert_any_call("/sbin/route delete -inet6 2001:db8:2::/64")

    def test_route_update_noop(self):
        """test"""
        obj = dict(descr="GW_WAN route", network="10.3.0.0/16", gateway="GW_WAN")
        self.do_module_test(obj, changed=False)

    def test_route_update_network(self):
        """test"""
        obj = dict(descr="GW_WAN route", network="10.4.0.0/16", gateway="GW_WAN")
        command = "update route 'GW_WAN route' set network='10.4.0.0/16'"
        self.do_module_test(obj, command=command)

    def test_route_update_gateway(self):
        """test"""
        obj = dict(descr="GW_WAN route", network="10.3.0.0/16", gateway="GW_LAN")
        command = "update route 'GW_WAN route' set gateway='GW_LAN'"
        self.do_module_test(obj, command=command)
        self.run_command.assert_not_called()

    def test_route_update_disable(self):
        """test: disabling a route removes it from the routing table once"""
        self.load_fixtures()
        args = dict(descr="GW_WAN route", network="10.3.0.0/16", gateway="GW_WAN", disabled=True)
        with set_module_args(dict(args, _ansible_check_mode=True)):
            self.changed(True)
        self.run_command.assert_not_called()
        with set_module_args(args):
            result = self.changed(True)
            self.assertEqual(result["commands"], ["update route 'GW_WAN route' set disabled=True"])
            self.changed(False)
        self.run_command.assert_called_once_with("/sbin/route delete -inet 10.3.0.0/16")

    def test_route_update_already_disabled(self):
        """test: updating a disabled route does not touch the routing table"""
        self.add_route(network="10.5.0.0/16", gateway="GW_WAN", descr="disabled route", disabled=None)
        with set_module_args(dict(descr="disabled route", network="10.5.0.0/16", gateway="GW_LAN", disabled=True)):
            self.changed(True)
        self.run_command.assert_not_called()

    def test_route_delete_error_after_save(self):
        self.load_fixtures()
        self.run_command.return_value = (1, "delete net 10.3.0.0/16: entry in use", "")
        with set_module_args(dict(descr="GW_WAN route", state="absent")):
            result = self.failed()
        self.assertTrue(result["changed"])
        self.assertEqual(result["rc"], 1)
        self.assertIn("entry in use", result["stdout"])
        self.phpshell.assert_not_called()

    def test_route_delete_already_absent_from_kernel(self):
        self.run_command.return_value = (1, "delete net 10.3.0.0/16: not in table\n", "")
        with set_module_args(dict(descr="GW_WAN route", state="absent")):
            self.execute_module(changed=True)
        self.phpshell.assert_called_once()
        self.assertIn("if ($retval != 0) exit(1);", self.phpshell.call_args[0][0])

    def test_route_delete(self):
        """test"""
        obj = dict(descr="GW_WAN route")
        command = "delete route 'GW_WAN route'"
        self.do_module_test(obj, command=command, delete=True)

    def test_route_delete_alias(self):
        """test"""
        obj = dict(descr="GW_WAN alias")
        command = "delete route 'GW_WAN alias'"
        self.do_module_test(obj, command=command, delete=True)

    def test_route_create_dhcp(self):
        """test"""
        obj = dict(descr="test_route", network="1.2.3.4/24", gateway="VPN_DHCP")
        command = "create route 'test_route', network='1.2.3.4/24', gateway='VPN_DHCP'"
        self.do_module_test(obj, command=command)

    def test_route_create_dhcp6(self):
        """test"""
        obj = dict(descr="test_route", network="2001::/56", gateway="VPN_DHCP6")
        command = "create route 'test_route', network='2001::/56', gateway='VPN_DHCP6'"
        self.do_module_test(obj, command=command)

    def add_route(self, **fields):
        """add a route with fields to the test config"""
        self.load_fixtures()
        config = ET.parse(self.tmp_file)
        route_elt = ET.SubElement(config.find("staticroutes"), "route")
        for field, value in fields.items():
            ET.SubElement(route_elt, field).text = value
        config.write(self.tmp_file, encoding="utf-8")

    def routes_to(self, network):
        """return the routes to network in the resulting config"""
        self.assertTrue(self.load_xml_result())
        return [route_elt for route_elt in self.xml_result.find("staticroutes") if route_elt.findtext("network") == network]

    def test_route_create_duplicate_network(self):
        """test: the network has a route already"""
        obj = dict(descr="test_route", network="10.3.0.0/16", gateway="GW_LAN")
        msg = "A route to these destination networks already exists: 10.3.0.0/16"
        self.do_module_test(obj, msg=msg, failed=True)

    def test_route_create_duplicate_network_host_bits(self):
        """test: the network is compared as the GUI stores it"""
        obj = dict(descr="test_route", network="10.3.1.0/16", gateway="GW_LAN")
        msg = "A route to these destination networks already exists: 10.3.0.0/16"
        self.do_module_test(obj, msg=msg, failed=True)

    def test_route_create_duplicate_alias(self):
        """test: the network is in the alias of another route"""
        obj = dict(descr="test_route", network="lan_voip_poc3", gateway="GW_LAN")
        msg = "A route to these destination networks already exists: 172.16.3.0/24"
        self.do_module_test(obj, msg=msg, failed=True)

    def test_route_create_duplicate_disabled(self):
        """test: a disabled route to a network that has a route is allowed"""
        obj = dict(descr="test_route", network="10.3.0.0/16", gateway="GW_LAN", disabled=True)
        command = "create route 'test_route', network='10.3.0.0/16', gateway='GW_LAN', disabled=True"
        self.do_module_test(obj, command=command)

    def test_route_update_duplicate_network(self):
        """test"""
        obj = dict(descr="GW_WAN route", network="lan_voip_poc2", gateway="GW_WAN")
        msg = "A route to these destination networks already exists: 172.16.2.0/24"
        self.do_module_test(obj, msg=msg, failed=True)

    def test_route_update_existing_duplicate(self):
        """test: as in the GUI, a route that already shares its network with another route can be saved again"""
        self.add_route(network="10.3.0.0/16", gateway="GW_LAN", descr="backup")
        with set_module_args(dict(descr="GW_WAN route", network="10.3.0.0/16", gateway="GW_WAN")):
            self.changed(False)
        with set_module_args(dict(descr="GW_WAN route", network="10.3.0.0/16", gateway="GW_LAN")):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update route 'GW_WAN route' set gateway='GW_LAN'"])
        with set_module_args(dict(descr="test_route", network="10.3.0.0/16", gateway="GW_WAN")):
            result = self.failed()
        self.assertEqual(result["msg"], "A route to these destination networks already exists: 10.3.0.0/16")

    def test_route_create_with_route_without_descr(self):
        """test: a route without description in the config"""
        self.add_route(network="10.5.0.0/16", gateway="GW_WAN")
        with set_module_args(dict(descr="test_route", network="1.2.3.0/24", gateway="GW_LAN")):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["create route 'test_route', network='1.2.3.0/24', gateway='GW_LAN'"])
        self.assertEqual(len(self.routes_to("10.5.0.0/16")), 1)

    def test_route_match_network(self):
        """test: the route to the network is renamed"""
        obj = dict(descr="test_route", network="10.3.0.0/16", gateway="GW_WAN", match_network=True)
        command = "update route 'GW_WAN route' set descr='test_route'"
        self.do_module_test(obj, command=command)
        self.assertEqual([route_elt.findtext("descr") for route_elt in self.routes_to("10.3.0.0/16")], ["test_route"])

    def test_route_match_network_without_descr(self):
        """test: a route without description gets one"""
        self.add_route(network="10.5.0.0/16", gateway="GW_WAN")
        args = dict(descr="test_route", network="10.5.0.0/16", gateway="GW_LAN", match_network=True)
        with set_module_args(args):
            result = self.changed(True)
        self.assertEqual(result["commands"], ["update route '10.5.0.0/16' set descr='test_route', gateway='GW_LAN'"])
        self.assertEqual([route_elt.findtext("descr") for route_elt in self.routes_to("10.5.0.0/16")], ["test_route"])
        with set_module_args(args):
            self.changed(False)

    def test_route_match_network_create(self):
        """test: no route to the network"""
        obj = dict(descr="test_route", network="1.2.3.0/24", gateway="GW_LAN", match_network=True)
        command = "create route 'test_route', network='1.2.3.0/24', gateway='GW_LAN'"
        self.do_module_test(obj, command=command)

    def test_route_match_network_descr_first(self):
        """test: the route with the description is updated, not the route to the network"""
        obj = dict(descr="GW_WAN route", network="10.4.0.0/16", gateway="GW_WAN", match_network=True)
        command = "update route 'GW_WAN route' set network='10.4.0.0/16'"
        self.do_module_test(obj, command=command)

    def test_route_match_network_multiple(self):
        """test: a disabled route to the same network"""
        self.add_route(network="10.3.0.0/16", gateway="GW_LAN", descr="backup", disabled=None)
        with set_module_args(dict(descr="test_route", network="10.3.0.0/16", gateway="GW_WAN", match_network=True)):
            result = self.failed()
        self.assertEqual(result["msg"], "Found multiple routes to 10.3.0.0/16.")

    def test_route_match_network_delete(self):
        """test"""
        obj = dict(descr="test_route", network="10.3.0.0/16", match_network=True)
        command = "delete route 'GW_WAN route'"
        self.do_module_test(obj, command=command, delete=True)
        self.assertEqual(self.routes_to("10.3.0.0/16"), [])
