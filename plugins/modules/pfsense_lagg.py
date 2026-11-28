#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2025, Diogo Ferrario
# Copyright: (c) 2026, Romain Tiennot
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: pfsense_lagg
version_added: "0.8.0"
author:
  - Diogo Ferrario (@dio-it)
  - Romain Tiennot (@RomainTie)
short_description: Manage pfSense LAGG interfaces
description:
  - Manage pfSense link aggregation (LAGG) interfaces, as Interfaces > Assignments > LAGGs does.
options:
  laggif:
    description:
      - The LAGG interface, V(lagg) followed by a number, for example V(lagg0).
      - When set, it identifies the LAGG, and a new LAGG takes this name.
      - When omitted, O(descr) identifies the LAGG, and a new LAGG takes the first free name, as in the webGUI.
    type: str
  descr:
    description:
      - The description of the LAGG.
      - It identifies the LAGG when O(laggif) is omitted, and must then be unique among the LAGGs.
      - When omitted, the description is empty.
    type: str
  members:
    description:
      - The physical interfaces that the LAGG aggregates, for example V(igb0).
      - As in the webGUI, an interface cannot be a member if it is assigned, even to a disabled interface, or if it is a member of another LAGG.
        It cannot be a member either if a VLAN, a QinQ or a PPP uses it, since the LAGG takes over its traffic.
      - pfSense keeps them in the order of its interface list, so their order here does not matter.
        Use O(failovermaster) to choose the master port of a V(failover) LAGG.
      - Required when O(state=present).
    type: list
    elements: str
  proto:
    description:
      - The LAGG protocol.
      - V(none) disables any traffic without disabling the LAGG interface.
      - V(lacp) uses the IEEE 802.3ad Link Aggregation Control Protocol (LACP) to negotiate the aggregation with the peer.
      - V(failover) sends and receives traffic only through the master port. If it becomes unavailable, the next active port is used.
      - V(loadbalance) balances outgoing traffic across the active ports on a hash of the packet headers, and accepts incoming
        traffic from any active port. This is a static setup, without negotiation with the peer.
      - V(roundrobin) distributes outgoing traffic through all active ports in turn, and accepts incoming traffic from any active port.
      - Required when O(state=present).
    choices: [ "none", "lacp", "failover", "loadbalance", "roundrobin" ]
    type: str
  failovermaster:
    description:
      - The master port of a V(failover) LAGG, one of O(members), or V(auto) for the first member in the order of the interface list.
      - Only used with O(proto=failover), where it defaults to V(auto).
    type: str
  lacptimeout:
    description:
      - The LACP timeout mode. With V(slow), LACP PDUs are sent every 30 seconds, and with V(fast), every second.
      - Only used with O(proto=lacp), where it defaults to V(slow).
    choices: [ "slow", "fast" ]
    type: str
  lagghash:
    description:
      - The packet layers hashed to choose the port of each packet. V(l2) is the source and destination MAC addresses
        and the VLAN tag, V(l3) the source and destination IP addresses, and V(l4) the source and destination ports.
      - Only used with O(proto=lacp) and O(proto=loadbalance), where it defaults to V(l2,l3,l4).
      - pfSense versions older than CE 2.7.0 and Plus 22.05 ignore it.
    choices: [ "l2,l3,l4", "l2", "l3", "l4", "l2,l3", "l3,l4", "l2,l4" ]
    type: str
  state:
    description: State in which to leave the LAGG.
    choices: [ "present", "absent" ]
    default: present
    type: str
notes:
  - As in the webGUI, creating or changing a LAGG recreates its interface, then reconfigures the interface it is assigned to,
    and its VLANs and their interfaces. Traffic through the LAGG stops for a moment.
    Unlike the webGUI, a change that pfSense would apply the same way is only saved. This is the case for the description,
    and for O(failovermaster), O(lacptimeout) or O(lagghash) saved with its default value when the LAGG did not have it,
    for example after an upgrade from a version without this option.
  - As in the webGUI, a LAGG assigned to an interface or used by a VLAN cannot be deleted. The module also refuses to delete
    a LAGG used by a QinQ or a PPP.
  - pfSense does not synchronize LAGGs to a high availability peer. Configure them on each node.
"""

EXAMPLES = r"""
- name: Aggregate two ports with LACP
  pfsensible.core.pfsense_lagg:
    laggif: lagg0
    descr: LAN
    members:
      - igb0
      - igb1
    proto: lacp
    lacptimeout: fast

- name: Add a failover LAGG with igb3 as master, named with the first free laggN
  pfsensible.core.pfsense_lagg:
    descr: WAN
    members:
      - igb2
      - igb3
    proto: failover
    failovermaster: igb3

- name: Remove a LAGG
  pfsensible.core.pfsense_lagg:
    laggif: lagg0
    state: absent
"""

RETURN = r"""
commands:
  description: The changes, as pseudo-CLI commands.
  returned: always
  type: list
  elements: str
  sample:
    - "create lagg 'lagg0', members='igb0,igb1', descr='LAN', proto='lacp', lacptimeout='fast', lagghash='l2,l3,l4'"
    - "update lagg 'lagg1' set proto='failover', failovermaster='auto', lacptimeout=none, lagghash=none"
    - "delete lagg 'lagg0'"
diff:
  description: The LAGG settings before and after the task.
  returned: always
  type: dict
  sample:
    before: {}
    after:
      members: igb2,igb3
      descr: WAN
      laggif: lagg1
      proto: failover
      failovermaster: igb3
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.core.plugins.module_utils.lagg import PFSenseLaggModule, LAGG_ARGUMENT_SPEC, LAGG_REQUIRED_IF


def main():
    module = AnsibleModule(argument_spec=LAGG_ARGUMENT_SPEC, required_if=LAGG_REQUIRED_IF, supports_check_mode=True)

    pfmodule = PFSenseLaggModule(module)
    # Pass params for testing framework
    pfmodule.run(module.params)
    pfmodule.commit_changes()


if __name__ == "__main__":
    main()
