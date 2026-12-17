# Copyright: (c) 2018, Frederic Bor <frederic.bor@wanadoo.fr>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from ansible_collections.pfsensible.core.plugins.modules import pfsense_ipsec_proposal
from ansible_collections.pfsensible.core.plugins.module_utils.ipsec_proposal import PFSenseIpsecProposalModule
from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args
from .pfsense_module import TestPFSenseModule
from parameterized import parameterized


class TestPFSenseIpsecProposalModule(TestPFSenseModule):
    module = pfsense_ipsec_proposal

    def __init__(self, *args, **kwargs):
        super(TestPFSenseIpsecProposalModule, self).__init__(*args, **kwargs)
        self.pfmodule = PFSenseIpsecProposalModule

    def get_config_file(self):
        """get config file"""
        return "pfsense_ipsec_proposal_config.xml"

    ##############
    # tests utils
    #
    def get_target_elt(self, obj, absent=False, module_result=None):
        """get the generated proposal xml definition"""
        elt_filter = {}
        elt_filter["descr"] = obj["descr"]

        ipsec_elt = self.assert_has_xml_tag("ipsec", elt_filter)
        if ipsec_elt is None:
            return None

        encryption_elt = ipsec_elt.find("encryption")
        if encryption_elt is None:
            return None

        for item_elt in encryption_elt:
            elt = item_elt.find("dhgroup")
            if elt is None or elt.text != str(obj["dhgroup"]):
                continue

            elt = item_elt.find("hash-algorithm")
            if elt is None or elt.text != obj["hash"]:
                continue

            elt = item_elt.find("prf-algorithm")
            if elt is None or elt.text != obj.get("prf", "sha256"):
                continue

            encalg_elt = item_elt.find("encryption-algorithm")
            if encalg_elt is None:
                continue

            elt = encalg_elt.find("name")
            if elt is None or elt.text != obj["encryption"]:
                continue

            elt = encalg_elt.find("keylen")
            if (elt is None or elt.text in (None, "")) and obj.get("key_length") is None:
                return item_elt
            if elt is not None and elt.text == str(obj.get("key_length")):
                return item_elt
        return None

    def check_target_elt(self, obj, target_elt):
        """test the xml definition of proposal elt"""
        if target_elt is None:
            self.fail("Unable to find proposal on " + obj["descr"])

    ##############
    # tests
    #
    @parameterized.expand([["2.5.0"], ["2.5.2"]])
    def test_ipsec_proposal_create(self, pfsense_version):
        """test creation of a new proposal"""
        self.get_version.return_value = pfsense_version
        proposal = dict(descr="test_tunnel", encryption="aes128gcm", key_length=128, hash="sha256", dhgroup=21)
        command = "create ipsec_proposal 'test_tunnel', encryption='aes128gcm', key_length=128, hash='sha256', dhgroup='21', prf='sha256'"
        self.do_module_test(proposal, command=command)

    # ML-KEM (35-37) and hybrid DH groups, pfSense #17390
    @parameterized.expand(
        [["35"], ["36"], ["37"], ["2035"], ["2036"], ["2037"], ["2135"], ["2136"], ["2137"], ["3135"], ["3136"], ["3137"], ["3235"], ["3236"], ["3237"]]
    )
    def test_ipsec_proposal_create_mlkem(self, dhgroup):
        """test creation of a proposal with an ML-KEM or hybrid DH group, then a repeat run that changes nothing"""
        self.get_version.return_value = "2.5.2"
        proposal = dict(descr="test_tunnel", encryption="aes", key_length=256, hash="sha256", dhgroup=int(dhgroup))
        command = "create ipsec_proposal 'test_tunnel', encryption='aes', key_length=256, hash='sha256', dhgroup='%s', prf='sha256'" % dhgroup
        self.do_module_test(proposal, command=command)

        with set_module_args(self.args_from_var(proposal)):
            self.assertEqual(self.changed(False)["commands"], [])

    @parameterized.expand([["2.5.0"], ["2.5.2"]])
    def test_ipsec_proposal_create_nokeylen(self, pfsense_version):
        """test creation of a new proposal"""
        self.get_version.return_value = pfsense_version
        proposal = dict(descr="test_tunnel2", encryption="cast128", hash="sha256", dhgroup=21)
        command = "create ipsec_proposal 'test_tunnel2', encryption='cast128', hash='sha256', dhgroup='21', prf='sha256'"
        self.do_module_test(proposal, command=command)

    @parameterized.expand([["2.5.0"], ["2.5.2"]])
    def test_ipsec_proposal_delete(self, pfsense_version):
        """test deletion of an ipsec proposal"""
        self.get_version.return_value = pfsense_version
        proposal = dict(descr="test_tunnel", encryption="aes128gcm", key_length=128, hash="sha256", dhgroup=14, state="absent")
        command = "delete ipsec_proposal 'test_tunnel', encryption='aes128gcm', key_length=128, hash='sha256', dhgroup='14', prf='sha256'"
        self.do_module_test(proposal, delete=True, command=command)

    def test_ipsec_proposal_delete_with_explicit_prf_and_apply_disabled(self):
        self.load_fixtures()
        proposal = dict(descr="test_tunnel", encryption="aes128gcm", key_length=128, hash="sha256", dhgroup=14, prf="sha384", apply=False)
        with set_module_args(proposal):
            result = self.changed(True)
        self.assertEqual(
            result["diff"]["after"],
            {"encryption-algorithm": {"name": "aes128gcm", "keylen": "128"}, "hash-algorithm": "sha256", "dhgroup": "14", "prf-algorithm": "sha384"},
        )

        absent = dict(proposal, state="absent")
        with set_module_args(dict(absent, _ansible_check_mode=True)):
            self.changed(True)
        with set_module_args(absent):
            self.changed(True)
        with set_module_args(absent):
            self.changed(False)

        self.assertTrue(self.load_xml_result())
        self.assertIsNone(self.get_target_elt(proposal))
        self.assertIsNotNone(self.get_target_elt(dict(proposal, prf="sha256")))
        self.phpshell.assert_not_called()

    def test_ipsec_proposal_delete_without_prf_matches_a_nondefault_prf(self):
        self.load_fixtures()
        proposal = dict(descr="test_tunnel2", encryption="cast128", hash="sha256", dhgroup=21)
        with set_module_args(dict(proposal, prf="sha384")):
            self.changed(True)
        with set_module_args(dict(proposal, state="absent")):
            self.changed(True)

        self.assertTrue(self.load_xml_result())
        self.assertIsNone(self.get_target_elt(dict(proposal, prf="sha384")))

    @parameterized.expand([["2.5.0"], ["2.5.2"]])
    def test_ipsec_proposal_update_noop(self, pfsense_version):
        """test not updating a ipsec proposal"""
        self.get_version.return_value = pfsense_version
        proposal = dict(descr="test_tunnel", encryption="aes128gcm", key_length=128, hash="sha256", dhgroup=14)
        self.do_module_test(proposal, changed=False)

    def test_ipsec_proposal_wrong_keylen(self):
        """test using a wrong key_length"""
        proposal = dict(descr="test_tunnel", encryption="aes128gcm", key_length=256, hash="sha256", dhgroup=14)
        msg = "key_length for encryption aes128gcm must be one of: 64, 96, 128."
        self.do_module_test(proposal, msg=msg, failed=True)

    def test_ipsec_proposal_wrong_tunnel(self):
        """test using a wrong tunnel"""
        proposal = dict(descr="test_tunnel3", encryption="aes128gcm", key_length=128, hash="sha256", dhgroup=14)
        msg = "No ipsec tunnel named test_tunnel3"
        self.do_module_test(proposal, msg=msg, failed=True)

    def test_ipsec_proposal_wrong_encryption(self):
        """test using a wrong encryption"""
        proposal = dict(descr="test_tunnel2", encryption="aes128gcm", key_length=128, hash="sha256", dhgroup=14)
        msg = "Encryption Algorithm AES-GCM can only be used with IKEv2"
        self.do_module_test(proposal, msg=msg, failed=True)
