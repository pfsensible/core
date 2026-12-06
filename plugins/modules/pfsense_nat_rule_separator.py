#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Orion Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = """
---
module: pfsense_nat_rule_separator
version_added: "0.8.0"
author: Orion Poplawski (@opoplawski)
short_description: Manage pfSense NAT port forward rule separators
description:
  - Add, update, or remove separators on the Firewall > NAT > Port Forward tab.
  - Separators are shared across all interfaces on that tab.
options:
  name:
    description: The text identifying the separator.
    required: true
    type: str
  state:
    description: Whether the separator should be present or absent.
    choices: [present, absent]
    default: present
    type: str
  color:
    description: The separator's color.
    choices: [info, warning, danger, success]
    default: info
    type: str
  after:
    description:
      - The description of the port forward rule to place the separator after, or C(top).
      - Mutually exclusive with O(before).
    type: str
  before:
    description:
      - The description of the port forward rule to place the separator before, or C(bottom).
      - Mutually exclusive with O(after).
      - When neither position is specified, new separators go at the bottom and existing separators keep their positions.
    type: str
attributes:
  check_mode:
    description: Predict changes without writing the configuration.
    support: full
  diff_mode:
    description: Report the separator fields before and after a change.
    support: full
"""

EXAMPLES = """
- name: Group web service port forwards
  pfsensible.core.pfsense_nat_rule_separator:
    name: Web services
    before: HTTPS to web server
    color: info

- name: Remove the web services separator
  pfsensible.core.pfsense_nat_rule_separator:
    name: Web services
    state: absent
"""

RETURN = """
commands:
  description: Pseudo-CLI commands describing the changes.
  returned: success
  type: list
  elements: str
  sample: ["create nat_rule_separator 'Web services', color='info', before='HTTPS to web server'"]
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.core.plugins.module_utils.rule_separator import (
    NAT_RULE_SEPARATOR_ARGUMENT_SPEC,
    PFSenseNatRuleSeparatorModule,
)


def main():
    module = AnsibleModule(
        argument_spec=NAT_RULE_SEPARATOR_ARGUMENT_SPEC,
        mutually_exclusive=[["after", "before"]],
        supports_check_mode=True,
    )
    separator = PFSenseNatRuleSeparatorModule(module)
    separator.run(module.params)
    separator.commit_changes()


if __name__ == "__main__":
    main()
