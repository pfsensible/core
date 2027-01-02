#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2019, Frederic Bor <frederic.bor@wanadoo.fr>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

ANSIBLE_METADATA = {"metadata_version": "1.1", "status": ["preview"], "supported_by": "community"}

DOCUMENTATION = """
---
module: pfsense_ipsec
version_added: 0.1.0
author: Frederic Bor (@f-bor)
short_description: Manage pfSense IPsec tunnels and phase 1 options
description:
  - Manage pfSense IPsec tunnels and phase 1 options
notes:
options:
  iketype:
    description: Internet Key Exchange protocol version to be used. Auto uses IKEv2 when initiator, and accepts either IKEv1 or IKEv2 as responder.
    required: false
    choices: [ 'ikev1', 'ikev2', 'auto' ]
    type: str
  protocol:
    description: IP family
    default: 'inet'
    choices: [ 'inet', 'inet6', 'both' ]
    type: str
  interface:
    description:
      - Interface or gateway group name for the local endpoint of this Phase 1 entry.
      - To use a virtual IP, prefix its name or address with "vip:".
    required: false
    type: str
  remote_gateway:
    description: Public IP address or host name of the remote gateway.
    required: false
    type: str
  nattport:
    description: UDP port for NAT-T on the remote gateway.
    required: false
    type: int
  disabled:
    description: Set this option to disable this phase1 without removing it from the list.
    required: false
    type: bool
  authentication_method:
    description: Authenticatin method. Must match the setting chosen on the remote side.
    choices: [ 'pre_shared_key', 'rsasig' ]
    type: str
  mode:
    description: Negotiation mode. Aggressive is more flexible, but less secure. Only for IkeV1 or Auto.
    choices: [ 'main', 'aggressive' ]
    type: str
  myid_type:
    description: Local identifier type.
    default: 'myaddress'
    choices: [ 'myaddress', 'address', 'fqdn', 'user_fqdn', 'asn1dn', 'keyid tag', 'dyn_dns', 'auto' ]
    type: str
  myid_data:
    description: Local identifier value.
    required: false
    type: str
  peerid_type:
    description: Remote identifier type.
    default: 'peeraddress'
    choices: [ 'any', 'peeraddress', 'address', 'fqdn', 'user_fqdn', 'asn1dn', 'keyid tag', 'auto' ]
    type: str
  peerid_data:
    description: Remote identifier value.
    required: false
    type: str
  certificate:
    description: a certificate previously configured
    required: false
    type: str
  certificate_authority:
    description: a certificate authority previously configured
    required: false
    type: str
  preshared_key:
    description: This key must match on both peers.
    required: false
    type: str
  lifetime:
    description: The lifetime defines how often the connection will be rekeyed, in seconds.
    default: 28800
    type: int
  rekey_time:
    description: Time, in seconds, before an IKE SA establishes new keys.
    required: False
    type: int
  reauth_time:
    description: Time, in seconds, before an IKE SA is torn down and recreated from scratch, including authentication.
    required: False
    type: int
  rand_time:
    description: A random value up to this amount will be subtracted from Rekey Time/Reauth Time to avoid simultaneous renegotiation.
    required: False
    type: int
  startaction:
    description: Set this option to force specific initiation/responder behavior for child SA (P2) entries.
    default: ''
    choices: [ '', 'none', 'start', 'trap' ]
    type: str
    version_added: 0.5.2
  closeaction:
    description: Set this option to control the behavior when the remote peer unexpectedly closes a child SA (P2).
    default: ''
    choices: [ '', 'none', 'start', 'trap' ]
    type: str
    version_added: 0.5.2
  disable_reauth:
    description: For IKEv2, true sets C(reauth_time) to zero and rejects nonzero values. To re-enable, set false and supply a positive timer.
    default: false
    type: bool
  mobike:
    description: (IKEv2 only) Set this option to control the use of MOBIKE
    default: 'off'
    choices: [ 'on', 'off' ]
    type: str
  gw_duplicates:
    description: Allow multiple phase 1 configurations with the same endpoint
    required: false
    type: bool
  splitconn:
    description: (IKEv2 only) Enable this to split connection entries with multiple phase 2 configurations
    default: false
    type: bool
  prfselect_enable:
    description:
      - Enable manual Pseudo-Random Function (PRF) selection. The web GUI shows it for IKEv2 only.
      - When it is off, pfSense leaves the PRF out of the IKE proposals. The PRF then follows the hash algorithm of each proposal,
        and the C(prf) of M(pfsensible.core.pfsense_ipsec_proposal) is stored but not used.
      - When not set, the current setting is left unchanged, as turning it on or off changes the IKE proposals.
    required: false
    type: bool
    version_added: 0.8.0
  nat_traversal:
    description:
      Set this option to enable the use of NAT-T (i.e. the encapsulation of ESP in UDP packets) if needed,
      which can help with clients that are behind restrictive firewalls.
    default: 'on'
    choices: [ 'on', 'force' ]
    type: str
  enable_dpd:
    description: Enable dead peer detection. When false, both DPD timers are removed even if supplied.
    default: True
    type: bool
  dpd_delay:
    description: Delay between requesting peer acknowledgement.
    default: 10
    type: int
  dpd_maxfail:
    description: Number of consecutive failures allowed before disconnect.
    default: 5
    type: int
  descr:
    description: The description of the IPsec tunnel
    required: true
    default: null
    type: str
  state:
    description: State in which to leave the IPsec tunnel
    choices: [ "present", "absent" ]
    default: present
    type: str
  apply:
    description: Apply VPN configuration on target pfSense
    default: True
    type: bool
"""


EXAMPLES = """
- name: Add simple tunnel
  pfsense_ipsec:
    state: present
    descr: test_tunnel
    interface: wan
    remote_gateway: 1.2.3.4
    iketype: ikev2
    authentication_method: pre_shared_key
    preshared_key: azerty123

- name: Remove tunnel
  pfsense_ipsec:
    state: absent
    descr: test_tunnel
"""

RETURN = """
commands:
    description: the set of commands that would be pushed to the remote device (if pfSense had a CLI)
    returned: always
    type: list
    sample: ["create ipsec 'test_tunnel', iketype='ikev2', protocol='inet', interface='wan', remote_gateway='1.2.3.4', ...", "delete ipsec 'test_tunnel'"]
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.core.plugins.module_utils.ipsec import PFSenseIpsecModule, IPSEC_ARGUMENT_SPEC, IPSEC_REQUIRED_IF


def main():
    module = AnsibleModule(argument_spec=IPSEC_ARGUMENT_SPEC, required_if=IPSEC_REQUIRED_IF, supports_check_mode=True)

    pfmodule = PFSenseIpsecModule(module)
    pfmodule.run(module.params)
    pfmodule.commit_changes()


if __name__ == "__main__":
    main()
