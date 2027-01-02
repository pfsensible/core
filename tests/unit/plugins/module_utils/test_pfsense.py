# Copyright: (c) 2022, Orion Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from xml.etree import ElementTree as ET

from ansible_collections.community.internal_test_tools.tests.unit.compat.mock import Mock, patch
from ansible_collections.pfsensible.core.plugins.module_utils.module_base import PFSenseModuleBase
from ansible_collections.pfsensible.core.plugins.module_utils.pfsense import PFSenseModule
from ansible_collections.pfsensible.core.tests.unit.plugins.modules.pfsense_module import TestPFSenseModule

# Keep the real methods for tests that exercise them directly.
PHP = PFSenseModule.php
PHPSHELL = PFSenseModule.phpshell
GET_VERSION = PFSenseModule.get_version


class TestPFSense(TestPFSenseModule):
    def __init__(self, *args, **kwargs):
        super(TestPFSense, self).__init__(*args, **kwargs)

    def setUp(self):
        super(TestPFSense, self).setUp()
        self.pfsense = PFSenseModule(None)
        self.mock_get_version = patch("ansible_collections.pfsensible.core.plugins.module_utils.pfsense.PFSenseModule.get_version", wraps=self.my_get_version)
        self.get_version = self.mock_get_version.start()

    def tearDown(self):
        super(TestPFSense, self).tearDown()
        self.mock_get_version.stop()

    def my_get_version(self):
        return self.version

    def test_nested_root_creation(self):
        module = Mock(argument_spec={})
        root = self.pfsense.root
        unrelated = ET.SubElement(root, "outbound")

        self.assertIsNone(self.pfsense.get_element("nat/outbound"))
        self.assertIsNone(PFSenseModuleBase(module, self.pfsense, root="nat/outbound").root_elt)
        self.assertIsNone(root.find("nat"))

        pfmodule = PFSenseModuleBase(module, self.pfsense, root="nat/outbound", create_root=True, node="rule")
        self.assertIs(pfmodule.root_elt, root.find("nat/outbound"))
        self.assertIs(root.find("outbound"), unrelated)
        self.assertEqual(pfmodule.elements, [])

        repeated = PFSenseModuleBase(module, self.pfsense, root="nat/outbound", create_root=True, node="rule")
        self.assertIs(repeated.root_elt, pfmodule.root_elt)
        self.assertEqual(len(root.findall("nat/outbound")), 1)

    def test_missing_root_for_node_fails_cleanly(self):
        module = Mock(argument_spec={})
        module.fail_json.side_effect = RuntimeError
        with self.assertRaises(RuntimeError):
            PFSenseModuleBase(module, self.pfsense, root="nat/outbound", node="rule")
        module.fail_json.assert_called_once_with(msg="Unable to find configuration path 'nat/outbound'.")

    def test_nested_package_root_creation(self):
        module = Mock(argument_spec={})
        root = self.pfsense.root
        packages = ET.SubElement(root, "installedpackages")
        package = ET.SubElement(packages, "package")
        ET.SubElement(package, "name").text = "Example Package"

        pfmodule = PFSenseModuleBase(module, self.pfsense, package="Example Package", root="example/settings", create_root=True)
        self.assertIs(pfmodule.package_elt, package)
        self.assertIs(pfmodule.root_elt, packages.find("example/settings"))
        self.assertIsNone(root.find("example"))

    def test_find_elt_multiple_matches_fails_cleanly(self):
        """several matches give a module failure that shows the search, not an AttributeError"""
        self.pfsense.module = Mock()
        self.pfsense.module.fail_json.side_effect = RuntimeError
        for refid in ("6a1b2c3d4e5f1", "6a1b2c3d4e5f2"):
            cert = ET.SubElement(self.pfsense.root, "cert")
            ET.SubElement(cert, "refid").text = refid
            ET.SubElement(cert, "descr").text = "dup-cert"

        self.assertEqual(len(self.pfsense.find_elt("cert", "dup-cert", multiple_ok=True)), 2)
        self.assertEqual(self.pfsense.find_cert_elt("6a1b2c3d4e5f2", search_field="refid").findtext("refid"), "6a1b2c3d4e5f2")
        with self.assertRaises(RuntimeError):
            self.pfsense.find_cert_elt("dup-cert")
        self.pfsense.module.fail_json.assert_called_once_with(msg="Found multiple elements matching cert[descr='dup-cert'].")

    def test_find_cert_elt_by_descr_or_refid(self):
        """a certificate is found by its description, else by its refid, and a shared description needs the refid"""
        self.pfsense.module = Mock()
        self.pfsense.module.fail_json.side_effect = RuntimeError
        for refid, descr in (("6a1b2c3d4e5f1", "dup-cert"), ("6a1b2c3d4e5f2", "dup-cert"), ("6a1b2c3d4e5f3", "6a1b2c3d4e5f1")):
            cert = ET.SubElement(self.pfsense.root, "cert")
            ET.SubElement(cert, "refid").text = refid
            ET.SubElement(cert, "descr").text = descr

        def refid(cert):
            elt = self.pfsense.find_cert_elt_by_descr_or_refid(cert, "sslcert")
            return None if elt is None else elt.findtext("refid")

        self.assertEqual(refid("6a1b2c3d4e5f2"), "6a1b2c3d4e5f2")
        # a description wins over a refid
        self.assertEqual(refid("6a1b2c3d4e5f1"), "6a1b2c3d4e5f3")
        self.assertIsNone(refid("missing"))
        self.pfsense.module.fail_json.assert_not_called()
        with self.assertRaises(RuntimeError):
            refid("dup-cert")
        self.pfsense.module.fail_json.assert_called_once_with(
            msg="Found multiple certificates with description 'dup-cert'. Set sslcert to the refid of the one to use."
        )

    @patch("ansible_collections.pfsensible.core.plugins.module_utils.pfsense.subprocess.check_output")
    def test_get_version(self, check_output):
        check_output.return_value = "2.8.0_1\n"
        self.assertEqual(GET_VERSION(), "2.8.0_1")
        check_output.assert_called_once_with(["pkg-static", "query", "%v", "pfSense-base"], text=True)

        check_output.return_value = "\n"
        with self.assertRaisesRegex(RuntimeError, "returned no version for pfSense-base"):
            GET_VERSION()

    def test_is_version(self):
        self.pfsense.pfsense_version = None
        self.version = "2.6.0"
        assert self.pfsense.is_version([2, 5, 0])
        assert self.pfsense.is_version([2, 6, 0])
        assert not self.pfsense.is_version([2, 7, 0])
        assert not self.pfsense.is_version([22, 2])
        assert not self.pfsense.is_version([2, 5, 0], or_more=False)
        assert not self.pfsense.is_version([21, 2])
        self.pfsense.pfsense_version = None
        self.version = "22.02"
        assert not self.pfsense.is_version([2, 6, 0])
        assert not self.pfsense.is_version([2, 7, 0])
        assert self.pfsense.is_version([21, 1])
        assert self.pfsense.is_version([21, 3])
        assert self.pfsense.is_version([22, 2])
        assert not self.pfsense.is_version([22, 7])
        assert not self.pfsense.is_version([23, 1])
        assert not self.pfsense.is_version([21, 2], or_more=False)

    def test_phpshell(self):
        self.pfsense.module = Mock()
        self.pfsense.module.run_command.return_value = (0, "", "")
        for debug, prefix in ((True, "global $config;\nglobal $debug;\n$debug = 1;\n"), (False, "global $config;\n")):
            PHPSHELL(self.pfsense, "filter_configure();", debug=debug)
            self.pfsense.module.run_command.assert_called_with("/usr/local/sbin/pfSsh.php dummy", data=prefix + "filter_configure();\nexec\nexit")

    def test_php_nonzero_status_with_valid_json(self):
        module = self.pfsense.module = Mock()
        module.run_command.return_value = (4, '{"private": true}', "PHP error")
        module.fail_json.side_effect = RuntimeError
        with self.assertRaises(RuntimeError):
            PHP(self.pfsense, "private script")
        details = module.fail_json.call_args[1]
        self.assertEqual(details["rc"], 4)
        self.assertFalse(details["changed"])
        self.assertNotIn("private", repr(details))
