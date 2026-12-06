#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Orion Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: pfsense_cron
short_description: Manage pfSense cron entries
version_added: "0.8.0"
description:
  - Manage entries in the pfSense system crontab.
  - By default, all seven cron fields are required and matched exactly.
  - When O(keys) is set, a matching entry can be updated with just the fields supplied.
    Creating an entry always requires all seven cron fields.
options:
  minute:
    description: Cron minute field.
    type: str
  hour:
    description: Cron hour field.
    type: str
  mday:
    description: Cron day of the month field.
    type: str
  month:
    description: Cron month field.
    type: str
  wday:
    description: Cron day of the week field.
    type: str
  who:
    description: System user that runs the command.
    type: str
  command:
    description: Command to run, on a single line.
    type: str
  keys:
    description:
      - Cron fields whose values together identify an entry. Each listed field must be supplied.
      - The list must be nonempty and contain distinct fields.
      - With O(state=absent), only the listed fields are used to select entries for removal.
    type: list
    elements: str
    choices: [minute, hour, mday, month, wday, who, command]
  state:
    description:
      - With V(present), create an entry if none matches, update a single match, or fail if more than one entry matches.
      - With V(absent), remove all matching entries.
    type: str
    default: present
    choices: [present, absent]
attributes:
  check_mode:
    description: Predict whether the cron configuration would change.
    support: full
  diff_mode:
    description: Show the matched entries before and after the task.
    support: full
author: Orion Poplawski (@opoplawski)
"""

EXAMPLES = r"""
- name: Schedule a nightly configuration backup
  pfsensible.core.pfsense_cron:
    minute: "0"
    hour: "3"
    mday: "*"
    month: "*"
    wday: "*"
    who: root
    command: /usr/local/bin/backup-config.sh

- name: Ensure the configuration backup runs at 04:15
  pfsensible.core.pfsense_cron:
    keys: [who, command]
    minute: "15"
    hour: "4"
    mday: "*"
    month: "*"
    wday: "*"
    who: root
    command: /usr/local/bin/backup-config.sh

- name: Remove the root user's configuration backup entries
  pfsensible.core.pfsense_cron:
    keys: [who, command]
    who: root
    command: /usr/local/bin/backup-config.sh
    state: absent
"""

RETURN = r"""
commands:
  description: Commands describing the changes to the cron entries.
  returned: always
  type: list
  elements: str
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.core.plugins.module_utils.module_base import PFSenseModuleBase


CRON_FIELDS = ("minute", "hour", "mday", "month", "wday", "who", "command")
CRON_ARGUMENT_SPEC = dict(
    **{field: dict(type="str") for field in CRON_FIELDS},
    keys=dict(type="list", elements="str", choices=list(CRON_FIELDS)),
    state=dict(type="str", choices=["present", "absent"], default="present"),
)
CRON_UPDATE_PHP = """
require_once("services.inc");
configure_cron();
"""


class PFSenseCronModule(PFSenseModuleBase):
    """Manage pfSense cron entries."""

    @staticmethod
    def get_argument_spec():
        return CRON_ARGUMENT_SPEC

    def __init__(self, module, pfsense=None):
        super().__init__(
            module,
            pfsense,
            name="pfsense_cron",
            root="cron",
            node="item",
            key=None,
            create_root=True,
            update_php=CRON_UPDATE_PHP,
            non_xml_params=("keys",),
        )
        self.match_fields = CRON_FIELDS

    def _validate_params(self):
        keys = self.params["keys"]
        if keys is not None and (not keys or len(keys) != len(set(keys))):
            self.module.fail_json(msg="keys must be a nonempty list of distinct cron fields")
        self.match_fields = keys if keys is not None else CRON_FIELDS

        missing = [field for field in self.match_fields if self.params[field] is None]
        if missing:
            self.module.fail_json(msg="Missing cron fields required for matching: " + ", ".join(missing))

        if self.params["state"] == "absent":
            return

        for field in CRON_FIELDS:
            value = self.params[field]
            if value is None:
                continue
            if not value.strip() or "\n" in value or "\r" in value:
                self.module.fail_json(msg=f"{field} must have a nonempty, single-line value")
            if field != "command" and any(character.isspace() for character in value):
                self.module.fail_json(msg=f"{field} must be a single cron field without whitespace")

    def _params_to_obj(self, obj=None):
        return self._convert_params(obj)

    def _matching_entries(self):
        for item in self.root_elt.findall(self.node):
            entry = self.pfsense.element_to_dict(item)
            if all(entry.get(field) == self.obj[field] for field in self.match_fields):
                yield item

    def _find_target(self):
        # Removal uses every match, while an update needs a unique target.
        if self.params["state"] == "absent":
            return None
        matches = list(self._matching_entries())
        if len(matches) > 1:
            self.module.fail_json(msg=f"Found {len(matches)} cron entries matching " + ", ".join(self.match_fields))
        return matches[0] if matches else None

    def _create_target(self):
        missing = [field for field in CRON_FIELDS if field not in self.obj]
        if missing:
            self.module.fail_json(msg="Missing cron fields required for creation: " + ", ".join(missing))
        return super()._create_target()

    def _remove(self):
        before = []
        for item in self._matching_entries():
            self.target_elt = item
            super()._remove()
            before.append(self.diff["before"])
        self.diff["before"] = dict(cron=before)
        self.diff["after"] = dict(cron=[])

    def _run_post(self):
        if self.params["state"] == "present":
            for side in ("before", "after"):
                entry = self.diff[side]
                self.diff[side] = dict(cron=[entry] if entry else [])

    def _get_obj_name(self):
        return ", ".join(f"{field}={self.obj[field]!r}" for field in self.match_fields)

    def _log_fields(self, before=None):
        if before is not None:
            return super()._log_fields(before)
        return "".join(self.format_cli_field(self.obj, field) for field in CRON_FIELDS if field not in self.match_fields)

    def _update(self):
        rc, stdout, stderr = self.pfsense.phpshell(self.update_php, debug=False)
        if rc:
            self.module.fail_json(msg="Failed to reload cron after saving the configuration", changed=True, rc=rc, stdout=stdout, stderr=stderr)
        return rc, stdout, stderr


def main():
    module = AnsibleModule(argument_spec=CRON_ARGUMENT_SPEC, supports_check_mode=True)
    pfmodule = PFSenseCronModule(module)
    pfmodule.run(module.params)
    pfmodule.commit_changes()


if __name__ == "__main__":
    main()
