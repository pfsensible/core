# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args
from ansible_collections.pfsensible.core.plugins.modules import pfsense_rewrite_config
from .pfsense_module import TestPFSenseModule


class TestPFSenseRewriteConfig(TestPFSenseModule):
    module = pfsense_rewrite_config

    def test_rewrite_failure(self):
        self.phpshell.return_value = (8, "", "write failed")
        with set_module_args({}):
            result = self.failed()
        self.assertFalse(result["changed"])
        self.assertEqual(result["rc"], 8)
        self.assertEqual(result["stderr"], "write failed")

    def test_rewrite_check_mode(self):
        with set_module_args(dict(_ansible_check_mode=True)):
            self.changed(True)
        self.phpshell.assert_not_called()
