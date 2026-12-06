#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Orion Poplawski <orion@nwra.com>
# Copyright: (c) 2021, Jan Wenzel <jan.wenzel@gonicus.de>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: pfsense_telegraf
short_description: Manage pfSense Telegraf configuration
version_added: "0.8.0"
author: Jan Wenzel (@coffeelover)

description:
  - Manage the configuration of the installed pfSense Telegraf package.
  - Omitted options preserve existing settings.

requirements:
  - The pfSense Telegraf package must be installed.

options:
  enable:
    description: Enable or disable Telegraf. A new configuration is disabled unless enabled explicitly.
    type: bool
  interval:
    description: Collection interval in seconds. The package defaults to 10 seconds.
    type: int
  telegraf_output:
    description:
      - Select one of the package's built-in outputs. Pass an empty list to clear the selection.
      - Use O(telegraf_raw_config) to configure additional outputs.
    type: list
    elements: str
    choices: [influxdb, elasticsearch, graphite]
  influx_server:
    description: InfluxDB HTTP or UDP endpoint URL. Required when Telegraf is enabled with the InfluxDB output.
    type: str
  influx_db:
    description: InfluxDB database for metrics. Required when Telegraf is enabled with the InfluxDB output.
    type: str
  influx_user:
    description: Username for the InfluxDB connection.
    type: str
  influx_pass:
    description: Password for the InfluxDB connection. Pass an empty string to clear it.
    type: str
  insecure_skip_verify:
    description: Skip TLS certificate verification for the InfluxDB connection.
    type: bool
  shortname:
    description: Report the short hostname instead of the fully qualified domain name.
    type: bool
  elasticsearch_server:
    description: Elasticsearch HTTP endpoint URL. Required when Telegraf is enabled with the Elasticsearch output.
    type: str
  graphite_server:
    description: Graphite endpoint in host and port format. Required when Telegraf is enabled with the Graphite output.
    type: str
  graphite_prefix:
    description: Prefix for Graphite metrics. The package defaults to V(monitor).
    type: str
  graphite_timeout:
    description: Timeout for sending to Graphite in seconds. The package defaults to 2 seconds.
    type: int
  haproxy_enable:
    description: Collect HAProxy statistics.
    type: bool
  haproxy_port:
    description: Local port serving HAProxy statistics. The package defaults to port 2200.
    type: int
  netstat_enable:
    description: Collect netstat metrics.
    type: bool
  ping_enable:
    description: Collect ping metrics for the configured ping hosts.
    type: bool
  ping_host_1:
    description: First host to ping.
    type: str
  ping_host_2:
    description: Second host to ping.
    type: str
  ping_host_3:
    description: Third host to ping.
    type: str
  ping_host_4:
    description: Fourth host to ping.
    type: str
  telegraf_raw_config:
    description: Additional TOML appended to the generated Telegraf configuration. Pass an empty string to clear it.
    type: str
"""

EXAMPLES = r"""
- name: Send metrics to InfluxDB
  pfsensible.core.pfsense_telegraf:
    enable: true
    telegraf_output: [influxdb]
    influx_server: https://influxdb.example.com:8086
    influx_db: pfsense
    influx_user: telegraf
    influx_pass: "{{ vault_telegraf_password }}"

- name: Send metrics to InfluxDB 2.x using additional configuration
  pfsensible.core.pfsense_telegraf:
    enable: true
    telegraf_output: []
    telegraf_raw_config: |
      [[outputs.influxdb_v2]]
        urls = ["https://influxdb.example.com:8086"]
        token = "{{ vault_telegraf_token }}"
        organization = "example"
        bucket = "pfsense"

- name: Disable Telegraf and retain its configuration
  pfsensible.core.pfsense_telegraf:
    enable: false
"""

RETURN = r"""
commands:
    description: Pseudo-CLI commands describing configuration changes.
    returned: always
    type: list
    elements: str
    sample: ["update telegraf telegraf set enable=False"]
"""

from base64 import b64encode

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.core.plugins.module_utils.module_config_base import PFSenseModuleConfigBase

OUTPUT_FIELDS = {
    "influxdb": ("influx_server", "influx_db"),
    "elasticsearch": ("elasticsearch_server",),
    "graphite": ("graphite_server",),
}
SECRET_FIELDS = ("influx_pass", "telegraf_raw_config")
REDACTED = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"

TELEGRAF_ARGUMENT_SPEC = dict(
    enable=dict(type="bool"),
    interval=dict(type="int"),
    telegraf_output=dict(type="list", elements="str", choices=list(OUTPUT_FIELDS)),
    influx_server=dict(type="str"),
    influx_db=dict(type="str"),
    influx_user=dict(type="str"),
    influx_pass=dict(type="str", no_log=True),
    insecure_skip_verify=dict(type="bool"),
    shortname=dict(type="bool"),
    elasticsearch_server=dict(type="str"),
    graphite_server=dict(type="str"),
    graphite_prefix=dict(type="str"),
    graphite_timeout=dict(type="int"),
    haproxy_enable=dict(type="bool"),
    haproxy_port=dict(type="int"),
    netstat_enable=dict(type="bool"),
    ping_enable=dict(type="bool"),
    ping_host_1=dict(type="str"),
    ping_host_2=dict(type="str"),
    ping_host_3=dict(type="str"),
    ping_host_4=dict(type="str"),
    telegraf_raw_config=dict(type="str", no_log=True),
)

TELEGRAF_PHP_COMMAND_SET = """
require_once("/usr/local/pkg/telegraf.inc");
telegraf_resync_config();
"""


def parse_output(pfmodule, name, params, obj):
    outputs = params[name]
    # The GUI stores a comma-delimited string, but the package matches a single output name.
    if len(outputs) > 1:
        pfmodule.module.fail_json(msg="telegraf_output accepts at most one built-in output")
    obj[name] = ",".join(outputs)


def encode_base64(_pfmodule, name, params, obj):
    obj[name] = b64encode(params[name].encode()).decode("ascii")


class PFSenseTelegrafModule(PFSenseModuleConfigBase):
    """Manage the Telegraf package settings."""

    @staticmethod
    def get_argument_spec():
        return TELEGRAF_ARGUMENT_SPEC

    def __init__(self, module, pfsense=None):
        super(PFSenseTelegrafModule, self).__init__(
            module,
            pfsense,
            name="pfsense_telegraf",
            package="Telegraf",
            root="telegraf",
            node="config",
            create_root=True,
            # Initialize new records with the empty fields the package GUI writes.
            create_default=dict.fromkeys(TELEGRAF_ARGUMENT_SPEC, ""),
            bool_values={field: ("", "on") for field, spec in TELEGRAF_ARGUMENT_SPEC.items() if spec["type"] == "bool"},
            arg_route={
                "telegraf_output": {"parse": parse_output},
                **{field: {"parse": encode_base64} for field in SECRET_FIELDS},
            },
            update_php=TELEGRAF_PHP_COMMAND_SET,
        )

    def _find_target(self):
        return self.root_elt.find(self.node)

    def _validate_params(self):
        for field in ("interval", "graphite_timeout"):
            value = self.params.get(field)
            if value is not None and value <= 0:
                self.module.fail_json(msg=f"{field} must be a positive integer")
        port = self.params.get("haproxy_port")
        if port is not None and not 1 <= port <= 65535:
            self.module.fail_json(msg="haproxy_port must be between 1 and 65535")

    def _params_to_obj(self):
        obj = super(PFSenseTelegrafModule, self)._params_to_obj()
        if obj.get("enable") == "on":
            output = obj.get("telegraf_output", "")
            missing = [field for field in OUTPUT_FIELDS.get(output, ()) if not obj.get(field, "").strip()]
            if missing:
                self.module.fail_json(msg=f"The {output} output requires " + ", ".join(missing))
        return obj

    def run(self, params):
        if any(params.get(field) is not None for field in self.argument_spec):
            super(PFSenseTelegrafModule, self).run(params)

    def _run_post(self):
        before, after = self.diff["before"], self.diff["after"]
        for field in SECRET_FIELDS:
            if before.get(field):
                before[field] = "(previous value)" if after.get(field) and after[field] != before[field] else REDACTED
            if after.get(field):
                after[field] = REDACTED

    @staticmethod
    def fvalue_bool(value):
        return str(value == "on")

    def _log_fields(self, before=None):
        after = self.diff["after"]
        fields = []
        for field, spec in self.argument_spec.items():
            value = after.get(field)
            if before is not None and value == before.get(field):
                continue
            if field in SECRET_FIELDS and value:
                fields.append(f"{field}={REDACTED}")
            else:
                formatter = self.fvalue_bool if spec["type"] == "bool" else None
                entry = self.format_cli_field(after, field, add_comma=False, fvalue=formatter)
                if entry:
                    fields.append(entry)
        fields = ", ".join(fields)
        return ", " + fields if before is None and fields else fields


def main():
    module = AnsibleModule(argument_spec=TELEGRAF_ARGUMENT_SPEC, supports_check_mode=True)
    pfmodule = PFSenseTelegrafModule(module)
    pfmodule.run(module.params)
    pfmodule.commit_changes()


if __name__ == "__main__":
    main()
