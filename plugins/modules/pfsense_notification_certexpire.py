#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Romain Tiennot
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: pfsense_notification_certexpire

short_description: Manage pfSense certificate expiration notification settings

version_added: "0.8.0"

description:
  - Manage the Certificate Expiration settings of System > Advanced > Notifications.
  - Omitted options preserve existing settings.
  - When the settings have never been saved, the module creates them with the defaults of the webGUI for the omitted options.
  - pfSense reads the settings at its daily check of the certificates, so there is nothing to apply.

options:
  enable:
    description:
      - Enable daily notifications of expired and soon-to-expire certificates.
      - Stored as C(enabled) or C(disabled), as the webGUI does. pfSense checks the certificates unless the value is C(disabled).
    type: bool
  expiredays:
    description:
      - Certificate Expiration Threshold, the maximum number of days before its expiration at which a certificate is reported. It must be a positive integer.
      - Since pfSense CE 2.9.0 and Plus 26.03, pfSense reports a certificate at the lesser of this value and one third of its lifetime minus one day.
      - pfSense uses 27 days when this setting has never been saved.
    type: int
  ignore_revoked:
    description:
      - Do not report certificates that have been revoked.
      - Stored as C(enabled) or C(disabled), as the webGUI does.
    type: bool

author: Romain Tiennot (@RomainTie)
"""

EXAMPLES = r"""
- name: Report certificates 30 days before they expire, except the revoked ones
  pfsensible.core.pfsense_notification_certexpire:
    enable: true
    expiredays: 30
    ignore_revoked: true

- name: Disable certificate expiration notifications
  pfsensible.core.pfsense_notification_certexpire:
    enable: false
"""

RETURN = r"""
commands:
    description: Pseudo-CLI commands describing configuration changes.
    returned: always
    type: list
    elements: str
    sample: ["update notification_certexpire certexpire set expiredays='30', ignore_revoked=True"]
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.core.plugins.module_utils.module_config_base import PFSenseModuleConfigBase

NOTIFICATION_CERTEXPIRE_ARGUMENT_SPEC = dict(
    enable=dict(type="bool"),
    expiredays=dict(type="int"),
    ignore_revoked=dict(type="bool"),
)

# boolean settings stored as (false value, true value)
BOOL_VALUES = {
    "enable": ("disabled", "enabled"),
    "ignore_revoked": ("disabled", "enabled"),
}


class PFSenseNotificationCertExpireModule(PFSenseModuleConfigBase):
    """Manage pfSense certificate expiration notification settings."""

    ##############################
    # unit tests
    #
    # Must be class method for unit test usage
    @staticmethod
    def get_argument_spec():
        """return argument spec"""
        return NOTIFICATION_CERTEXPIRE_ARGUMENT_SPEC

    def __init__(self, module, pfsense=None):
        super(PFSenseNotificationCertExpireModule, self).__init__(
            module,
            pfsense,
            name="pfsense_notification_certexpire",
            root="notifications",
            node="certexpire",
            create_root=True,
            bool_values=BOOL_VALUES,
            # what the webGUI writes when the settings are saved with their defaults
            create_default=dict(enable="enabled", ignore_revoked="disabled", expiredays="27"),
        )

    def _find_target(self):
        return self.root_elt.find(self.node)

    def _validate_params(self):
        expiredays = self.params.get("expiredays")
        if expiredays is not None and (isinstance(expiredays, bool) or expiredays <= 0):
            self.module.fail_json(msg="expiredays must be a positive integer")

    def run(self, params):
        if any(value is not None for value in params.values()):
            super(PFSenseNotificationCertExpireModule, self).run(params)

    ##############################
    # Logging
    #
    @staticmethod
    def _get_obj_name():
        """return obj's name"""
        return "certexpire"

    @staticmethod
    def _bools(settings):
        """return settings with the enabled or disabled values as True or False"""
        result = dict(settings)
        for param, values in BOOL_VALUES.items():
            if result.get(param) in values:
                result[param] = result[param] == values[1]
        return result

    def _log_fields(self, before=None):
        """generate pseudo-CLI command fields parameters"""
        values = ""
        if before is None:
            after = self._bools(self.obj)
            for param in self.argument_spec:
                values += self.format_cli_field(after, param)
        else:
            after = self._bools(self.diff["after"])
            before = self._bools(before)
            for param in self.argument_spec:
                values += self.format_updated_cli_field(after, before, param, add_comma=(values))
        return values


def main():
    module = AnsibleModule(argument_spec=NOTIFICATION_CERTEXPIRE_ARGUMENT_SPEC, supports_check_mode=True)

    pfmodule = PFSenseNotificationCertExpireModule(module)
    # Pass params for testing framework
    pfmodule.run(module.params)
    pfmodule.commit_changes()


if __name__ == "__main__":
    main()
