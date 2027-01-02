#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2018, Frederic Bor <frederic.bor@wanadoo.fr>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type


ANSIBLE_METADATA = {"metadata_version": "1.1", "status": ["preview"], "supported_by": "community"}

DOCUMENTATION = """
---
module: pfsense_setup
version_added: 0.1.0
author: Frederic Bor (@f-bor)
short_description: Manage pfSense general setup
description:
  - Manage pfSense general setup
notes:
options:
  hostname:
    description: Hostname of the firewall host, without domain part
    required: false
    type: str
  domain:
    description: Domain name of the firewall host
    required: false
    type: str
  dns_addresses:
    description: Space-separated DNS IP addresses. Omit to preserve the existing addresses.
    required: false
    type: str
  dns_hostnames:
    description:
      - Space-separated DNS hostnames in DNS server order. Use C(none) for a slot without a hostname.
      - Omit to preserve the existing hostname entries, even when changing the server addresses.
    required: false
    type: str
  dns_gateways:
    description:
      - Space-separated DNS gateways in DNS server order. Use C(none) for a slot without a gateway.
      - Omit to preserve the existing gateway entries, even when changing the server addresses.
      - A gateway cannot be assigned to a DNS server on a subnet pfSense treats as directly connected.
    required: false
    type: str
  dnsallowoverride:
    description: Allow DNS server list to be overridden by DHCP/PPP on WAN
    required: false
    type: bool
  dnslocalhost:
    required: false
    description: >
        Do not use the DNS Forwarder/DNS Resolver as a DNS server for the firewall.
        "" Use local DNS (127.0.0.1), fall back to remote DNS servers (Default)
        "local" Use local DNS (127.0.0), ignore remote DNS servers
        "remote" Use remote DNS server, ignore local DNS
        true will be mapped to "remote"
        false will be mapped to ""
    type: str
    choices: ["", "local", "remote", "true", "false"]
  timezone:
    description: Select a geographic region name (Continent/Location) to determine the timezone for the firewall.
    required: false
    type: str
  timeservers:
    description: Time servers, separated by space
    required: false
    type: str
  language:
    description: Language for the webConfigurator.
    required: false
    type: str
    choices: ['bs', 'de_DE', 'en_US', 'es_AR', 'es_ES', 'fr_FR', 'it_IT', 'ko_FR', 'nb_NO', 'nl_NL', 'pl_PL', 'pt_BR', 'pt_PT', 'ru_RU', 'zh_CN', 'zh_Hans_CN',
      'zh_Hans_HK', 'zh_Hant_TW']
  webguicert:
    description: SSL/TLS certificate for the web GUI.
    required: false
    type: str
    version_added: 0.7.2
  webguiport:
    description: >
      TCP port of the webConfigurator (System > Advanced > Admin Access), from 1 to 65535. V(0) removes the setting, and pfSense then uses its default
      port, 80 for HTTP or 443 for HTTPS. When the port changes, the module restarts the webConfigurator and reloads the filter, as the page does on save,
      so the anti-lockout rule follows the new port.
    required: false
    type: int
    version_added: 0.8.0
  webguiproto:
    description: >
      Protocol of the webConfigurator (System > Advanced > Admin Access). With V(https), the webConfigurator uses the certificate set by O(webguicert),
      and pfSense creates a self-signed one if that certificate is missing or not usable. When the protocol changes, the module restarts the
      webConfigurator and reloads the filter, as the page does on save, so the anti-lockout rule follows the default port of the new protocol.
    required: false
    type: str
    choices: ['http', 'https']
    version_added: 0.8.0
  max_procs:
    description: >
      Max Processes (System > Advanced > Admin Access): the number of webConfigurator processes to run, from 1 to 500. More processes allow more users
      or browsers to use the webConfigurator at the same time. pfSense runs 2 when this setting has never been saved. When it changes, the module
      restarts the webConfigurator, as the page does on save.
    required: false
    type: int
    version_added: 0.8.0
  disablehttpredirect:
    description: >
      Disable the webConfigurator redirect rule (System > Advanced > Admin Access). When this is not set and the webConfigurator uses HTTPS, it also
      listens on port 80 to redirect to HTTPS, and the anti-lockout rule includes port 80. When it changes, the module restarts the webConfigurator and
      reloads the filter, as the page does on save.
    required: false
    type: bool
    version_added: 0.8.0
  disablehsts:
    description: >
      Disable HTTP Strict Transport Security (System > Advanced > Admin Access). When this is not set, the webConfigurator sends the
      Strict-Transport-Security header over HTTPS, and browsers then use only HTTPS for the firewall name. When it changes, the module restarts the
      webConfigurator, as the page does on save.
    required: false
    type: bool
    version_added: 0.8.0
  ocsp_staple:
    description: >
      OCSP Must-Staple (System > Advanced > Admin Access): force OCSP stapling in nginx. The certificate must be uploaded as a full chain, or nginx
      ignores this option. When it changes, the module restarts the webConfigurator, as the page does on save.
    required: false
    type: bool
    version_added: 0.8.0
  loginautocomplete:
    description: >
      WebGUI Login Autocomplete (System > Advanced > Admin Access). When set, browsers may save the webConfigurator login credentials. Some security
      standards require this to be disabled.
    required: false
    type: bool
    version_added: 0.8.0
  quietlogin:
    description: >
      GUI login messages (System > Advanced > Admin Access). When set, successful logins to the webConfigurator are logged at a lower, non-emergency
      level. O(consolebell) controls the console bell on its own.
    required: false
    type: bool
    version_added: 0.8.0
  roaming:
    description: >
      Roaming (System > Advanced > Admin Access). When set, a webConfigurator login session stays valid when the IP address of the client changes.
      pfSense allows roaming when this setting has never been saved.
    required: false
    type: bool
    version_added: 0.8.0
  noantilockout:
    description: >
      Disable the webConfigurator anti-lockout rule (System > Advanced > Admin Access). When this is not set, access to the webConfigurator and to SSH on
      the LAN interface (the WAN interface on a firewall with a single interface) is always allowed, whatever the firewall rules say. Make sure a
      firewall rule allows this access before setting it, to avoid a lockout. The module reloads the filter, as the page does on save. The console menu
      option "Set interface(s) IP address" removes this setting.
    required: false
    type: bool
    version_added: 0.8.0
  pagenamefirst:
    description: >
      Browser tab text (System > Advanced > Admin Access). When set, the browser tab shows the page name first, followed by the host name. Each user can
      change it in their own settings.
    required: false
    type: bool
    version_added: 0.8.0
  webguicss:
    description: >
        Choose an alternative CSS file (if installed) to change the appearance of the webConfigurator. Custom themes are also supported.
        If you want to use a custom pfsense CSS theme you need to upload it to the appliance first.
        Standard choices are 'pfsense', 'pfsense-dark','pfsense-dark-BETA','pfsense-BETA', and 'Compact-RED'.
    required: false
    type: str
  webguifixedmenu:
    description: When enabled, menu remains visible at top of page
    required: false
    type: bool
  webguihostnamemenu:
    description: Replaces the Help menu title in the Navbar with the system hostname or FQDN.
    required: false
    choices: ['nohost', 'hostonly', 'fqdn']
    type: str
  session_timeout:
    description: >
        Time in minutes to expire idle management sessions. The default is 4 hours (240 minutes).
        Use 0 to never expire sessions. NOTE: This is a security risk!
    required: false
    type: int
  authmode:
    description: Authentication Server ('Local Database' means local (Default)), use name of configured ldap or radius server
    required: false
    type: str
  shellauth:
    description: Use Authentication Server for Shell Authentication. Default is false.
    type: bool
  pwhash:
    description: >
      Password Hash Algorithm (System > User Manager > Settings): the algorithm pfSense uses for the hashes of the passwords it sets for local users
      from now on. The existing hashes are kept. pfSense uses V(bcrypt) when this setting has never been saved.
    required: false
    type: str
    choices: ['bcrypt', 'sha512']
    version_added: 0.8.0
  auth_refresh_time:
    description: >
      Auth Refresh Time (System > User Manager > Settings): the time, in seconds from 0 to 3600, for which the webConfigurator keeps the groups an LDAP
      or RADIUS server returned for a user. Shorter times mean more queries to the authentication servers. pfSense uses 30 when this setting has never
      been saved.
    required: false
    type: int
    version_added: 0.8.0
  dashboardcolumns:
    description: Dashboard columns
    required: false
    type: int
  interfacessort:
    description: If selected, lists of interfaces will be sorted by description, otherwise they are listed wan,lan,optn...
    required: false
    type: bool
  dashboardavailablewidgetspanel:
    description: Show the Available Widgets panel on the Dashboard.
    required: false
    type: bool
  systemlogsfilterpanel:
    description: Show the Log Filter panel in System Logs.
    required: false
    type: bool
  systemlogsmanagelogpanel:
    description: Show the Manage Log panel in System Logs.
    required: false
    type: bool
  statusmonitoringsettingspanel:
    description: Show the Settings panel in Status Monitoring.
    required: false
    type: bool
  requirestatefilter:
    description: This option requires a filter to be entered before the states are displayed.
    required: false
    type: bool
  webguileftcolumnhyper:
    description: If selected, clicking a label in the left column will select/toggle the first item of the group.
    required: false
    type: bool
  disablealiaspopupdetail:
    description: If selected, the details in alias popups will not be shown, just the alias description (e.g. in Firewall Rules).
    required: false
    type: bool
  roworderdragging:
    description: Disables dragging rows to allow selecting and copying row contents and avoid accidental changes.
    required: false
    type: bool
  logincss:
    description:
      - Login page color as six hexadecimal digits with an optional trailing semicolon.
      - The forms C(1e3f75) and C(1e3f75;) both select Dark Blue.
    required: false
    type: str
  loginshowhost:
    description: Show hostname on login banner
    required: false
    type: bool
  nodnsrebindcheck:
    description: >
        Disable DNS Rebinding Checks. When this is not set, the system is protected against DNS Rebinding attacks. This blocks private IP responses from the
        configured DNS servers. Disable this protection if it interferes with webConfigurator access or name resolution in the environment.
    required: false
    type: bool
    version_added: 0.8.0
  nohttpreferercheck:
    description: >
      Disable HTTP_REFERER enforcement check. When this is not set, access to the webConfigurator is protected against HTTP_REFERER redirection attempts.
      Disable this protection if it interferes with webConfigurator access in certain corner cases such as using external scripts to interact with this system.
      More information on HTTP_REFERER is available from Wikipedia.
    required: false
    type: bool
    version_added: 0.8.0
  althostnames:
    description: >
      Alternate Hostnames for DNS Rebinding and HTTP_REFERER Checks: other host names or IP addresses by which the webConfigurator is reached. They are
      accepted by the DNS Rebinding and HTTP_REFERER checks. The list replaces the stored names, and an empty list removes them.
    required: false
    type: list
    elements: str
    version_added: 0.8.0
  ssh_enable:
    description:
      - Enable Secure Shell (System > Advanced > Admin Access).
      - When an SSH option (O(ssh_enable), O(ssh_port), O(ssh_auth) or O(ssh_agentforwarding)) changes, the module runs restart_SSHD(), as the page
        does on save. It stops the processes named C(sshd) and, when SSH is enabled, starts sshd again with the new settings. The module also reloads
        the filter, so the anti-lockout rule follows the SSH port.
      - The SSH sessions that are open, including the one Ansible uses to run the module, stay open with OpenSSH 9.8 or later, where each session runs
        in a process named C(sshd-session). With an older OpenSSH, such as OpenSSH 9.4 in pfSense CE 2.7.2, the sessions are processes named C(sshd)
        too, and the restart closes them.
      - The new settings apply to the next connections, including the ones of Ansible. Set O(ssh_port), O(ssh_auth) and O(ssh_enable) in line with the
        connection settings of the inventory.
    required: false
    type: bool
    version_added: 0.8.0
  ssh_port:
    description: >
      SSH port (System > Advanced > Admin Access), from 1 to 65535. V(0) removes the setting, and sshd then listens on port 22. When it changes, the
      module restarts sshd and reloads the filter, as described in O(ssh_enable).
    required: false
    type: int
    version_added: 0.8.0
  ssh_auth:
    description: >
      SSHd Key Only (System > Advanced > Admin Access): how SSH users log in. V(password_or_key) accepts a valid password or a valid authorized key,
      V(key_only) requires an authorized key, and V(password_and_key) requires both. The authorized keys are set for each user, with
      M(pfsensible.core.pfsense_user). The module stores it as the page does, in the C(sshdkeyonly) field: no field for V(password_or_key),
      C(enabled) for V(key_only) and C(both) for V(password_and_key). When it changes, the module restarts sshd, as described in O(ssh_enable).
    required: false
    type: str
    choices: ['password_or_key', 'key_only', 'password_and_key']
    version_added: 0.8.0
  ssh_agentforwarding:
    description: >
      Allow Agent Forwarding (System > Advanced > Admin Access): enable ssh-agent forwarding support. When it changes, the module restarts sshd, as
      described in O(ssh_enable).
    required: false
    type: bool
    version_added: 0.8.0
  sshguard_whitelist:
    description: >
      Addresses (in CIDR notation) listed will bypass login protection. The list replaces the stored addresses, and an empty list clears them: an empty
      field, as the web GUI stores it.
    required: false
    type: list
    elements: str
    version_added: 0.7.2
  sshguard_threshold:
    description: >
      Login Protection Threshold (System > Advanced > Admin Access): attackers are blocked when their cumulative attack score exceeds it. Most attacks have
      a score of 10. A multiple of 10, 10 or more, as the web form accepts. V(0) sets pfSense's default, 30: an empty field, as the web GUI stores it.
    required: false
    type: int
    version_added: 0.8.0
  sshguard_blocktime:
    description: >
      Login Protection Blocktime, in seconds: attackers are blocked for initially this time after exceeding the threshold. Subsequent blocks increase by a
      factor of 1.5. Attacks are unblocked at random intervals, so actual block times will be longer. A multiple of 10, 10 or more, as the web form accepts.
      V(0) sets pfSense's default, 120: an empty field, as the web GUI stores it.
    required: false
    type: int
    version_added: 0.8.0
  sshguard_detection_time:
    description: >
      Login Protection Detection time, in seconds: potential attackers are remembered for up to this time before their score is reset. A multiple of 10,
      10 or more, as the web form accepts. V(0) sets pfSense's default, 1800: an empty field, as the web GUI stores it.
    required: false
    type: int
    version_added: 0.8.0
  consolebell:
    description: >
      Console Bell (System > Advanced > Notifications). When set, emergency console messages, such as from a GUI login, trigger a bell in connected consoles
      including serial terminals. pfSense rings the bell when this setting has never been saved.
    required: false
    type: bool
    version_added: 0.8.0
  enableserial:
    description: >
      Serial Terminal (System > Advanced > Admin Access). When set, the first serial port is a console too, at the speed of O(serialspeed), and the
      console output and messages also go to it. On hardware that forces the serial console, pfSense uses it whatever this setting says.
      When it changes, the module runs console_configure(), as the page does on save. It writes the boot loader settings, which take effect at the
      next boot, and the terminal settings in C(/etc/ttys). init reloads these at once and restarts the console logins whose settings changed, which
      ends an open session on them.
    required: false
    type: bool
    version_added: 0.8.0
  serialspeed:
    description: >
      Serial Speed of the serial console (System > Advanced > Admin Access). pfSense uses 115200 when this setting has never been saved. When it
      changes, the module runs console_configure(), as the page does on save. The new speed takes effect at the next boot.
    required: false
    type: int
    choices: [115200, 57600, 38400, 19200, 14400, 9600]
    version_added: 0.8.0
  primaryconsole:
    description: >
      Primary Console (System > Advanced > Admin Access), used when O(enableserial) is set: the console that shows the boot script output. All
      consoles show the boot messages, the console messages and the console menu. When this setting has never been saved, the web page shows the
      console the system booted with, but the boot loader settings that pfSense writes make the serial console the primary one. When it changes, the
      module runs console_configure(), as the page does on save. The change takes effect at the next boot.
    required: false
    type: str
    choices: ['serial', 'video']
    version_added: 0.8.0
  disableconsolemenu:
    description: >
      Console menu (System > Advanced > Admin Access). When set, the console menu asks for a password. When it changes, the module runs
      console_configure(), as the page does on save. init then restarts the console logins at once, which ends an open console session.
    required: false
    type: bool
    version_added: 0.8.0
  powerd_enable:
    description: >
      PowerD (System > Advanced > Miscellaneous). The powerd utility monitors the system state and sets various power control options accordingly, using
      the modes set by O(powerd_ac_mode), O(powerd_battery_mode) and O(powerd_normal_mode).
    required: false
    type: bool
    version_added: 0.8.0
  powerd_ac_mode:
    description: >
      PowerD mode on AC power. V(hadp) is Hiadaptive, V(adp) Adaptive, V(min) Minimum and V(max) Maximum.
      pfSense uses V(hadp) when this setting has never been saved.
    required: false
    type: str
    choices: ['hadp', 'adp', 'min', 'max']
    version_added: 0.8.0
  powerd_battery_mode:
    description: PowerD mode on battery power. The values are those of O(powerd_ac_mode).
    required: false
    type: str
    choices: ['hadp', 'adp', 'min', 'max']
    version_added: 0.8.0
  powerd_normal_mode:
    description: PowerD mode when the power source is unknown. The values are those of O(powerd_ac_mode).
    required: false
    type: str
    choices: ['hadp', 'adp', 'min', 'max']
    version_added: 0.8.0
  gw_down_kill_states:
    description: >
      State Killing on Gateway Failure (System > Advanced > Miscellaneous): what to do with the states when a gateway is down during a filter reload.
      V(none) does not kill states, V(down) kills the states of the gateways which are down, and V(all) flushes all states. Killing the states of a down
      gateway only affects the states created by policy routing rules and reply-to, and a gateway can override V(none) and V(down).
      pfSense does not kill states when this setting has never been saved.
    required: false
    type: str
    choices: ['none', 'down', 'all']
    version_added: 0.8.0
  statepolicy:
    description: >
      Firewall State Policy (System > Advanced > Firewall & NAT). V(if-bound) binds the states to their interface, V(floating) does not.
      pfSense uses V(if-bound) when this setting has never been saved. A firewall rule can override it with its own state policy.
    required: false
    type: str
    choices: ['if-bound', 'floating']
    version_added: 0.8.0
  crypto_hardware:
    description:
      - The cryptographic accelerator module to load. Available modules depend on the target pfSense installation.
      - Typical valid options include V(aesni), V(aesni_cryptodev), V(cryptodev), and V(qat).
      - To unload the selected module, set this option to an empty string and then reboot.
    required: false
    type: str
    version_added: 0.7.2
  ipsec_mb:
    description: >
      IPsec-MB Cryptographic Acceleration (System > Advanced > Miscellaneous, pfSense Plus only). IPsec-MB assists VPN performance by replacing the
      cryptographic functions provided by the kernel for some algorithms with accelerated functions that use the optimal CPU SIMD instruction set available.
      This benefits any VPN using the accelerated algorithms in the kernel, which includes IPsec, OpenVPN DCO and WireGuard. A change takes effect at the
      next reboot. pfSense CE ignores this setting. pfSense Plus shows it only on supported hardware, and the module checks neither the edition nor the
      hardware, so set it only where the web GUI shows the checkbox. Elsewhere, saving the Miscellaneous page removes it.
    required: false
    type: bool
    version_added: 0.8.0
  thermal_hardware:
    description: >
      With a supported CPU, selecting a thermal sensor will load the appropriate driver to read its temperature. Setting this to "None" will attempt to read
      the temperature from an ACPI-compliant motherboard sensor instead, if one is present. If there is not a supported thermal sensor chip in the system, this
      option will have no effect. To unload the selected module, set this option to "" and then reboot.
    required: false
    type: str
    choices: ['', 'coretemp', 'amdtemp']
    version_added: 0.7.2
  ipv6allow:
    description: >
      Allow IPv6 (System > Advanced > Networking). When this is not set, all IPv6 traffic is blocked by the firewall.
    required: false
    type: bool
    version_added: 0.8.0
  maximumstates:
    description: >
      Firewall Maximum States (System > Advanced > Firewall & NAT): the maximum number of connections to hold in the firewall state table. V(0) sets
      pfSense's default, which depends on the memory of the system: an empty field, as the web GUI stores it.
    required: false
    type: int
    version_added: 0.8.0
  maximumfrags:
    description: >
      Firewall Maximum Fragment Entries (System > Advanced > Firewall & NAT): the maximum number of packet fragments to hold for reassembly by scrub rules.
      V(0) sets pfSense's default, 5000: an empty field, as the web GUI stores it.
    required: false
    type: int
    version_added: 0.8.0
  aliasesresolveinterval:
    description: >
      Aliases Hostnames Resolve Interval (System > Advanced > Firewall & NAT): the interval, in seconds, at which the hostnames configured on aliases are
      resolved. V(0) sets pfSense's default, 300: an empty field, as the web GUI stores it.
    required: false
    type: int
    version_added: 0.8.0
  reflectiontimeout:
    description: >
      Reflection Timeout (System > Advanced > Firewall & NAT), in seconds. It only applies to reflection on port forwards in NAT + proxy mode.
      V(0) sets pfSense's default, 2000: an empty field, as the web GUI stores it.
    required: false
    type: int
    version_added: 0.8.0
"""

EXAMPLES = """
- name: setup hostname and domain
  pfsense_setup:
    hostname: acme
    domain: corp.com

- name: setup theme
  pfsense_setup:
    webguicss: pfSense-dark

- name: timezone and language
  pfsense_setup:
    timezone: Europe/Paris
    language: fr
"""

RETURN = """
commands:
    description: the set of commands that would be pushed to the remote device (if pfSense had a CLI)
    returned: always
    type: list
    sample: ["update setup general set hostname='acme', domain='corp.com'"]
"""

import re
from os import listdir
from os.path import isfile, join
from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.core.plugins.module_utils.arg_route import p2o_cert
from ansible_collections.pfsensible.core.plugins.module_utils.arg_validate import validate_cert
from ansible_collections.pfsensible.core.plugins.module_utils.module_config_base import PFSenseModuleConfigBase


SETUP_ARGUMENT_SPEC = dict(
    hostname=dict(required=False, type="str"),
    domain=dict(required=False, type="str"),
    dns_addresses=dict(required=False, type="str"),
    dns_hostnames=dict(required=False, type="str"),
    dns_gateways=dict(required=False, type="str"),
    dnsallowoverride=dict(required=False, type="bool"),
    dnslocalhost=dict(
        required=False,
        type="str",
        choices=[
            "",
            "local",
            "remote",
            "true",
            "false",
        ],
    ),
    timezone=dict(required=False, type="str"),
    timeservers=dict(required=False, type="str"),
    language=dict(
        required=False,
        type="str",
        choices=[
            "bs",
            "de_DE",
            "en_US",
            "es_AR",
            "es_ES",
            "fr_FR",
            "it_IT",
            "ko_FR",
            "nb_NO",
            "nl_NL",
            "pl_PL",
            "pt_BR",
            "pt_PT",
            "ru_RU",
            "zh_CN",
            "zh_Hans_CN",
            "zh_Hans_HK",
            "zh_Hant_TW",
        ],
    ),
    session_timeout=dict(required=False, type="int"),
    authmode=dict(required=False, type="str"),
    shellauth=dict(required=False, type="bool"),
    webguicert=dict(required=False, type="str"),
    webguiport=dict(required=False, type="int"),
    webguicss=dict(required=False, type="str"),
    webguifixedmenu=dict(required=False, type="bool"),
    webguihostnamemenu=dict(required=False, type="str", choices=["nohost", "hostonly", "fqdn"]),
    dashboardcolumns=dict(required=False, type="int"),
    interfacessort=dict(required=False, type="bool"),
    dashboardavailablewidgetspanel=dict(required=False, type="bool"),
    systemlogsfilterpanel=dict(required=False, type="bool"),
    systemlogsmanagelogpanel=dict(required=False, type="bool"),
    statusmonitoringsettingspanel=dict(required=False, type="bool"),
    requirestatefilter=dict(required=False, type="bool"),
    webguileftcolumnhyper=dict(required=False, type="bool"),
    disablealiaspopupdetail=dict(required=False, type="bool"),
    roworderdragging=dict(required=False, type="bool"),
    logincss=dict(required=False, type="str"),
    loginshowhost=dict(required=False, type="bool"),
    nodnsrebindcheck=dict(required=False, type="bool"),
    nohttpreferercheck=dict(required=False, type="bool"),
    sshguard_whitelist=dict(required=False, type="list", elements="str"),
    sshguard_threshold=dict(required=False, type="int"),
    sshguard_blocktime=dict(required=False, type="int"),
    sshguard_detection_time=dict(required=False, type="int"),
    consolebell=dict(required=False, type="bool"),
    powerd_enable=dict(required=False, type="bool"),
    powerd_ac_mode=dict(required=False, type="str", choices=["hadp", "adp", "min", "max"]),
    powerd_battery_mode=dict(required=False, type="str", choices=["hadp", "adp", "min", "max"]),
    powerd_normal_mode=dict(required=False, type="str", choices=["hadp", "adp", "min", "max"]),
    gw_down_kill_states=dict(required=False, type="str", choices=["none", "down", "all"]),
    statepolicy=dict(required=False, type="str", choices=["if-bound", "floating"]),
    crypto_hardware=dict(required=False, type="str"),
    ipsec_mb=dict(required=False, type="bool"),
    thermal_hardware=dict(required=False, type="str", choices=["", "coretemp", "amdtemp"]),
    althostnames=dict(required=False, type="list", elements="str"),
    ipv6allow=dict(required=False, type="bool"),
    maximumstates=dict(required=False, type="int"),
    maximumfrags=dict(required=False, type="int"),
    aliasesresolveinterval=dict(required=False, type="int"),
    reflectiontimeout=dict(required=False, type="int"),
    webguiproto=dict(required=False, type="str", choices=["http", "https"]),
    max_procs=dict(required=False, type="int"),
    disablehttpredirect=dict(required=False, type="bool"),
    disablehsts=dict(required=False, type="bool"),
    ocsp_staple=dict(required=False, type="bool"),
    loginautocomplete=dict(required=False, type="bool"),
    quietlogin=dict(required=False, type="bool"),
    roaming=dict(required=False, type="bool"),
    noantilockout=dict(required=False, type="bool"),
    pagenamefirst=dict(required=False, type="bool"),
    enableserial=dict(required=False, type="bool"),
    serialspeed=dict(required=False, type="int", choices=[115200, 57600, 38400, 19200, 14400, 9600]),
    primaryconsole=dict(required=False, type="str", choices=["serial", "video"]),
    disableconsolemenu=dict(required=False, type="bool"),
    pwhash=dict(required=False, type="str", choices=["bcrypt", "sha512"]),
    auth_refresh_time=dict(required=False, type="int"),
    ssh_enable=dict(required=False, type="bool"),
    ssh_port=dict(required=False, type="int"),
    ssh_auth=dict(required=False, type="str", choices=["password_or_key", "key_only", "password_and_key"]),
    ssh_agentforwarding=dict(required=False, type="bool"),
)


def p2o_dnslocalhost(self, name, params, obj):
    if params[name] is not None:
        if str(params.get(name)).lower() in ["", "false"]:
            obj[name] = ""
        elif str(params.get(name)).lower() in ["remote", "true"]:
            obj[name] = "remote"
        elif params.get(name).lower() == "local":
            obj[name] = "local"


def p2o_network_list_to_space_separated(self, name, params, obj):
    if params[name] is not None:
        for net in params[name]:
            if not (self.pfsense.is_ipv4_network(net, strict=False) or self.pfsense.is_ipv6_network(net, strict=False)):
                self.module.fail_json(msg=f"Address {net} is not a valid network")
        # As the web GUI does, an empty list clears a stored list to an empty field and leaves a missing one missing
        # (obj holds the current settings)
        if params[name] or name in obj:
            obj[name] = " ".join(params[name])


def p2o_space_separated(self, name, params, obj):
    if params[name] is not None:
        obj[name] = " ".join(params[name])


def p2o_zero_default(self, name, params, obj):
    # 0 means pfSense's default: an empty field, as the web GUI saves an empty input. pfSense reads a missing field
    # the same way, so a missing field stays missing (obj holds the current settings).
    if params[name] != 0:
        obj[name] = str(params[name])
    elif name in obj:
        obj[name] = ""


def p2o_port(self, name, params, obj):
    # 0 means the default port: no value, and _params_to_obj() removes the stored one
    if params[name]:
        obj[name] = str(params[name])


# The ssh_auth values, stored in sshdkeyonly as the page stores them. password_or_key has no value, and
# _params_to_obj() removes the stored one.
SSH_AUTH_VALUES = dict(password_or_key=None, key_only="enabled", password_and_key="both")


def p2o_ssh_auth(self, name, params, obj):
    if SSH_AUTH_VALUES[params[name]] is not None:
        obj[name] = SSH_AUTH_VALUES[params[name]]


def p2o_webguicss(self, name, params, obj):
    if params[name] is not None:
        # Add .css suffix if not present
        if params[name][-4:] != ".css":
            obj[name] = params[name] + ".css"
        else:
            obj[name] = params[name]


def p2o_logincss(self, name, params, obj):
    color = params[name].lower().rstrip(";")
    current = (obj.get("webgui") or {}).get(name)
    if isinstance(current, str) and current.lower() in (color, color + ";"):
        obj[name] = current
    else:
        # The pfSense color picker uses a trailing semicolon for Dark Blue.
        obj[name] = "1e3f75;" if color == "1e3f75" else color


def validate_webguicss(self, webguicss):
    """check css style"""
    path = "/usr/local/www/css/"
    themes = [f for f in listdir(path) if isfile(join(path, f)) and f.endswith(".css") and f.find("login") == -1 and f.find("logo") == -1]
    themes = map(lambda x: x.replace(".css", ""), themes)
    if webguicss.rstrip(".css") not in themes:
        raise ValueError("The submitted theme '%s' could not be found. Pick a different theme." % webguicss)


def validate_crypto_hardware(self, crypto_hardware):
    if not crypto_hardware:
        return
    modules = self.pfsense.php(
        """
$include = stream_resolve_include_path('system_advanced_misc.inc');
if ($include !== false) {
    require_once($include);
}
echo json_encode(function_exists('getSystemAdvancedMiscCryptoModules') ? array_keys(getSystemAdvancedMiscCryptoModules()) : null);
"""
    )
    if modules is None:
        # Older releases define the choices in the page. Retain the existing options and the legacy BSD Crypto Device.
        modules = ("aesni", "aesni_cryptodev", "cryptodev", "qat")
    if crypto_hardware not in modules:
        raise ValueError("Please select a valid Cryptographic Accelerator.")


SETUP_ARG_ROUTE = dict(
    crypto_hardware=dict(validate=validate_crypto_hardware),
    dnslocalhost=dict(parse=p2o_dnslocalhost),
    logincss=dict(parse=p2o_logincss),
    sshguard_whitelist=dict(parse=p2o_network_list_to_space_separated),
    althostnames=dict(parse=p2o_space_separated),
    sshguard_threshold=dict(parse=p2o_zero_default),
    sshguard_blocktime=dict(parse=p2o_zero_default),
    sshguard_detection_time=dict(parse=p2o_zero_default),
    maximumstates=dict(parse=p2o_zero_default),
    maximumfrags=dict(parse=p2o_zero_default),
    aliasesresolveinterval=dict(parse=p2o_zero_default),
    reflectiontimeout=dict(parse=p2o_zero_default),
    webguicert=dict(parse=p2o_cert, validate=validate_cert),
    webguicss=dict(parse=p2o_webguicss, validate=validate_webguicss),
    webguiport=dict(parse=p2o_port),
    ssh_port=dict(parse=p2o_port),
    ssh_auth=dict(parse=p2o_ssh_auth),
)

# Booleans that map to different values
SETUP_BOOL_VALUES = dict(
    consolebell=("disabled", "enabled"),
    roaming=("disabled", "enabled"),
    ssh_agentforwarding=(None, "enabled"),
    ssh_enable=(None, "enabled"),
    webguifixedmenu=(None, "fixed"),
)

POWERD_PARAMS = ("powerd_enable", "powerd_ac_mode", "powerd_battery_mode", "powerd_normal_mode")

# The Firewall & NAT values, which take 0 for pfSense's default, with their labels on the page
FIREWALL_VALUES = dict(
    maximumstates="Firewall Maximum States",
    maximumfrags="Firewall Maximum Fragment Entries",
    aliasesresolveinterval="Aliases Hostnames Resolve Interval",
    reflectiontimeout="Reflection Timeout",
)

# The login protection values, which take 0 for pfSense's default
SSHGUARD_VALUES = ("sshguard_threshold", "sshguard_blocktime", "sshguard_detection_time")
SSHGUARD_PARAMS = ("sshguard_whitelist",) + SSHGUARD_VALUES

# The options of System > General Setup: a change runs what the page runs on save
GENERAL_SETUP_PARAMS = (
    "hostname",
    "domain",
    "dns_addresses",
    "dns_hostnames",
    "dns_gateways",
    "dnsallowoverride",
    "dnslocalhost",
    "timezone",
    "timeservers",
    "language",
    "webguicss",
    "webguifixedmenu",
    "webguihostnamemenu",
    "dashboardcolumns",
    "interfacessort",
    "dashboardavailablewidgetspanel",
    "systemlogsfilterpanel",
    "systemlogsmanagelogpanel",
    "statusmonitoringsettingspanel",
    "requirestatefilter",
    "webguileftcolumnhyper",
    "disablealiaspopupdetail",
    "roworderdragging",
    "logincss",
    "loginshowhost",
)

# The options of the pages that do not reload the filter on save: System > Advanced > Notifications and
# System > User Manager > Settings. The other pages do.
NO_FILTER_RELOAD_PARAMS = ("consolebell", "session_timeout", "authmode", "shellauth", "pwhash", "auth_refresh_time")

# The Admin Access options for which the page restarts the webConfigurator on save, besides the certificate and the port
WEBGUI_RESTART_PARAMS = ("webguiproto", "max_procs", "disablehttpredirect", "disablehsts", "ocsp_staple")

# The Admin Access options that console_configure() reads
CONSOLE_PARAMS = ("enableserial", "serialspeed", "primaryconsole", "disableconsolemenu")

SETUP_MAP_PARAM = [
    ("althostnames", "webgui/althostnames"),
    ("auth_refresh_time", "webgui/auth_refresh_time"),
    ("authmode", "webgui/authmode"),
    ("dashboardavailablewidgetspanel", "webgui/dashboardavailablewidgetspanel"),
    ("dashboardcolumns", "webgui/dashboardcolumns"),
    ("disablealiaspopupdetail", "webgui/disablealiaspopupdetail"),
    ("disablehsts", "webgui/disablehsts"),
    ("disablehttpredirect", "webgui/disablehttpredirect"),
    ("interfacessort", "webgui/interfacessort"),
    ("loginautocomplete", "webgui/loginautocomplete"),
    ("logincss", "webgui/logincss"),
    ("loginshowhost", "webgui/loginshowhost"),
    ("max_procs", "webgui/max_procs"),
    ("noantilockout", "webgui/noantilockout"),
    ("nodnsrebindcheck", "webgui/nodnsrebindcheck"),
    ("nohttpreferercheck", "webgui/nohttpreferercheck"),
    ("ocsp_staple", "webgui/ocsp-staple"),
    ("pagenamefirst", "webgui/pagenamefirst"),
    ("pwhash", "webgui/pwhash"),
    ("quietlogin", "webgui/quietlogin"),
    ("requirestatefilter", "webgui/requirestatefilter"),
    ("roaming", "webgui/roaming"),
    ("roworderdragging", "webgui/roworderdragging"),
    ("session_timeout", "webgui/session_timeout"),
    ("shellauth", "webgui/shellauth"),
    ("ssh_agentforwarding", "ssh/sshdagentforwarding"),
    ("ssh_auth", "ssh/sshdkeyonly"),
    ("ssh_enable", "ssh/enable"),
    ("ssh_port", "ssh/port"),
    ("statusmonitoringsettingspanel", "webgui/statusmonitoringsettingspanel"),
    ("systemlogsfilterpanel", "webgui/systemlogsfilterpanel"),
    ("systemlogsmanagelogpanel", "webgui/systemlogsmanagelogpanel"),
    ("webguicert", "webgui/ssl-certref"),
    ("webguicss", "webgui/webguicss"),
    ("webguifixedmenu", "webgui/webguifixedmenu"),
    ("webguihostnamemenu", "webgui/webguihostnamemenu"),
    ("webguileftcolumnhyper", "webgui/webguileftcolumnhyper"),
    ("webguiport", "webgui/port"),
    ("webguiproto", "webgui/protocol"),
]


class PFSenseSetupModule(PFSenseModuleConfigBase):
    """module managing pfsense routes"""

    @staticmethod
    def get_argument_spec():
        """return argument spec"""
        return SETUP_ARGUMENT_SPEC

    ##############################
    # init
    #
    def __init__(self, module, pfsense=None):
        super(PFSenseSetupModule, self).__init__(
            module,
            pfsense,
            name="pfsense_setup",
            root="pfsense",
            node="system",
            arg_route=SETUP_ARG_ROUTE,
            bool_style="absent/present",
            bool_values=SETUP_BOOL_VALUES,
            map_param=SETUP_MAP_PARAM,
        )
        self.route_cmds = list()
        self.params_to_delete = list()

    ##############################
    # params processing
    #
    @staticmethod
    def _dns_addresses(obj):
        addresses = obj.get("dnsserver") or []
        return [addresses] if isinstance(addresses, str) else addresses

    @staticmethod
    def _dns_slots(obj, suffix):
        slots = {}
        for key, value in obj.items():
            match = re.fullmatch(r"dns([1-9][0-9]*)" + suffix, key)
            if match:
                slots[int(match.group(1))] = value
        return slots

    def _dns_params_to_obj(self, params, obj):
        """Apply only the DNS options supplied by the task."""
        if params.get("dns_addresses") is not None:
            obj["dnsserver"] = obj.pop("dns_addresses").split()

        addresses = self._dns_addresses(obj)
        for param, suffix in (("dns_hostnames", "host"), ("dns_gateways", "gw")):
            if params.get(param) is None:
                continue

            values = obj.pop(param).split()
            previous = self._dns_slots(obj, suffix)
            for index, address in enumerate(addresses, 1):
                if index <= len(values):
                    value = values[index - 1]
                elif suffix == "host":
                    previous.pop(index, None)
                    continue
                else:
                    value = "none"
                if suffix == "host" and value == "none":
                    continue

                key = "dns{0}{1}".format(index, suffix)
                obj[key] = value
                if suffix == "gw" and value != previous.get(index):
                    if self.pfsense.is_ipv4_address(address):
                        self.route_cmds.append("/sbin/route delete {0}".format(address))
                    elif self.pfsense.is_ipv6_address(address):
                        self.route_cmds.append("/sbin/route delete -inet6 {0}".format(address))
                previous.pop(index, None)

            for index in previous:
                key = "dns{0}{1}".format(index, suffix)
                del obj[key]
                self.params_to_delete.append(key)

    def _params_to_obj(self):
        """return a dict from module params"""
        obj = super(PFSenseSetupModule, self)._params_to_obj()
        mapped = dict(SETUP_MAP_PARAM)
        # Mapped WebGUI and SSH flags are stored by presence. Drop disabled flags from the copied configuration, but keep the
        # ones stored with a value for false, such as roaming.
        for param, path in SETUP_MAP_PARAM:
            if self.params.get(param) is False and SETUP_BOOL_VALUES.get(param, (None,))[0] is None:
                self._remove_field(obj, path)
        # As the web GUI does, no value removes the setting
        for param, value in (("althostnames", []), ("webguiport", 0), ("ssh_port", 0), ("ssh_auth", "password_or_key")):
            if self.params.get(param) == value:
                self._remove_field(obj, mapped[param])
        self._dns_params_to_obj(self.params, obj)
        return obj

    @staticmethod
    def _remove_field(obj, path):
        """remove a mapped field, such as webgui/port, from obj"""
        section, field = path.split("/", 1)
        if isinstance(obj.get(section), dict):
            obj[section].pop(field, None)

    def _validate_hostname(self, hostname, name, strict=False):
        """check hostname, if strict is true, check if domain is omitted"""
        host = hostname.lower()
        groups = re.match(r"^(?:(?:[a-z_0-9]|[a-z_0-9][a-z_0-9\-]*[a-z_0-9])\.)*(?:[a-z_0-9]|[a-z_0-9][a-z_0-9\-]*[a-z_0-9\.])$", host)
        if groups is None:
            self.module.fail_json(msg="The {0} can only contain the characters A-Z, 0-9 and '-'. It may not start or end with '-'".format(name))

        if strict:
            groups = re.match(r"^(?:[a-z0-9_]|[a-z0-9_][a-z0-9_\-]*[a-z0-9_])$", host)
            if groups is None:
                self.module.fail_json(msg="A valid {0} is specified, but the domain name part should be omitted".format(name))

    def _validate_params(self):
        """do some extra checks on input parameters"""
        super(PFSenseSetupModule, self)._validate_params()
        params = self.params

        if params.get("dashboardcolumns") is not None and (params["dashboardcolumns"] < 1 or params["dashboardcolumns"] > 6):
            self.module.fail_json(msg="The submitted Dashboard Columns value is invalid.")

        if params.get("althostnames") is not None:
            for althostname in params["althostnames"]:
                if not (self.pfsense.is_ipv4_address(althostname) or self.pfsense.is_ipv6_address(althostname)):
                    self._validate_hostname(althostname, "alternate hostname {0}".format(althostname))

        for param, label in FIREWALL_VALUES.items():
            if params.get(param) is not None and params[param] < 0:
                self.module.fail_json(msg="The {0} value must be 0 or more.".format(label))

        # The web form takes a number from 1 to 65535 (min 1, max 65535)
        if params.get("webguiport") is not None and not 0 <= params["webguiport"] <= 65535:
            self.module.fail_json(msg="webguiport must be 0 (pfSense's default port) or a port number from 1 to 65535.")
        if params.get("ssh_port") is not None and not 0 <= params["ssh_port"] <= 65535:
            self.module.fail_json(msg="ssh_port must be 0 (pfSense's default port, 22) or a port number from 1 to 65535.")

        # The ranges the pages accept
        if params.get("max_procs") is not None and not 1 <= params["max_procs"] <= 500:
            self.module.fail_json(msg="max_procs must be a number from 1 to 500.")
        if params.get("auth_refresh_time") is not None and not 0 <= params["auth_refresh_time"] <= 3600:
            self.module.fail_json(msg="auth_refresh_time must be a number of seconds from 0 to 3600.")

        # The web form takes a multiple of 10, 10 or more (min 10, step 10)
        for param in SSHGUARD_VALUES:
            value = params.get(param)
            if value is not None and value != 0 and (value < 10 or value % 10 != 0):
                self.module.fail_json(msg="{0} must be 0 (pfSense's default) or a multiple of 10, 10 or more.".format(param))

        if params.get("domain") is not None:
            domain = params["domain"].lower()
            groups = re.match(r"^(?:(?:[a-z_0-9]|[a-z_0-9][a-z_0-9\-]*[a-z_0-9])\.)*(?:[a-z_0-9]|[a-z_0-9][a-z_0-9\-]*[a-z_0-9\.])$", domain)
            if groups is None:
                self.module.fail_json(msg="The domain may only contain the characters a-z, 0-9, '-' and '.'")

        if params.get("hostname") is not None:
            self._validate_hostname(params["hostname"], "hostname", True)

        if params.get("logincss") is not None and not re.fullmatch(r"[0-9a-fA-F]{6};?", params["logincss"]):
            self.module.fail_json(msg="logincss must contain six hexadecimal digits with an optional trailing semicolon.")

        if params.get("timezone") is not None:
            self._validate_timezone(params["timezone"])

        if params.get("timeservers") is not None:
            for timeserver in params["timeservers"].split(" "):
                self._validate_hostname(timeserver, "timeserver")

        if params.get("authmode") is not None:
            value = params.get("authmode")
            if value != "Local Database":
                authserver_elt = self.pfsense.find_elt("authserver", value, search_field="name", root_elt=self.root_elt.find(self.node))
                if authserver_elt is None:
                    self.module.fail_json(msg="Given authserver '{0}' could not be found.".format(value))

                if params.get("shellauth") is not None and params.get("shellauth") is True:
                    if authserver_elt.find("type").text == "ldap":
                        # check if ldap_pam_groupdn is set
                        if (
                            authserver_elt.find("ldap_pam_groupdn") is None
                            or authserver_elt.find("ldap_pam_groupdn").text is None
                            or authserver_elt.find("ldap_pam_groupdn").text == ""
                        ):
                            self.module.fail_json(msg="ldap_pam_groupdn not set for authserver '{0}'.".format(value))

        # DNS
        dns_addresses = []
        if params.get("dns_addresses") is not None:
            dns_addresses = params["dns_addresses"].split()
            for address in dns_addresses:
                if dns_addresses.count(address) > 1:
                    self.module.fail_json(msg="Each configured DNS server must have a unique IP address. Remove the duplicated IP.")

                if not (self.pfsense.is_ipv4_address(address) or self.pfsense.is_ipv6_address(address)):
                    self.module.fail_json(msg="A valid IP address must be specified for DNS server {0}.".format(address))

        if params.get("dns_hostnames") is not None:
            for hostname in params["dns_hostnames"].split():
                if hostname != "none":
                    self._validate_hostname(hostname, "DNS hostname")

        if params.get("dns_addresses") is not None or params.get("dns_gateways") is not None:
            if params.get("dns_addresses") is None:
                dns_addresses = [elt.text or "" for elt in self.root_elt.findall("system/dnsserver")]
            self._validate_dns_gateways(dns_addresses)

    def _validate_dns_gateways(self, dns_addresses):
        requested_gateways = self.params.get("dns_gateways")
        if requested_gateways is None:
            gateways = [self.root_elt.findtext(f"system/dns{index}gw") for index in range(1, len(dns_addresses) + 1)]
        else:
            gateways = requested_gateways.split()

        networks = None
        for address, gateway in zip(dns_addresses, gateways):
            if not address or not gateway or gateway == "none":
                continue

            if self.pfsense.find_gateway_elt(gateway, protocol="inet") is not None:
                if self.pfsense.is_ipv6_address(address):
                    self.module.fail_json(msg=f'The IPv4 gateway "{gateway}" can not be specified for IPv6 DNS server "{address}".')
            elif self.pfsense.find_gateway_elt(gateway, protocol="inet6") is not None:
                if self.pfsense.is_ipv4_address(address):
                    self.module.fail_json(msg=f'The IPv6 gateway "{gateway}" can not be specified for IPv4 DNS server "{address}".')
            else:
                self.module.fail_json(msg=f'The gateway "{gateway}" does not exist.')

            if networks is None:
                networks = self.pfsense.get_interfaces_networks()
            if self.pfsense.is_within_local_networks(address, networks):
                self.module.fail_json(msg=f"A gateway can not be assigned to DNS '{address}' server which is on a directly connected network.")

    def _validate_timezone(self, timezone):
        """check timezone"""
        path = "/usr/share/zoneinfo/"
        if not isfile(path + timezone) or timezone[:1] < "A" or timezone[:1] > "Z":
            self.module.fail_json(msg="The submitted timezone is invalid")

    ##############################
    # XML processing
    #
    def _get_params_to_remove(self):
        """returns the list of params to remove if they are not set"""
        to_remove = super(PFSenseSetupModule, self)._get_params_to_remove()
        to_remove.extend(self.params_to_delete)
        return to_remove

    ##############################
    # run
    #
    @staticmethod
    def _mapped_fields():
        """the mapped options, by section (webgui or ssh) and field"""
        return dict((tuple(path.split("/", 1)), param) for param, path in SETUP_MAP_PARAM)

    @staticmethod
    def _diff_fields(values):
        """the fields of the system section the module manages"""
        mapped = dict(SETUP_MAP_PARAM)
        mapped_fields = PFSenseSetupModule._mapped_fields()
        fields = dict()
        for key, value in values.items():
            if isinstance(value, dict) and any(section == key for section, field in mapped_fields):
                fields[key] = dict((field, value[field]) for field in value if (key, field) in mapped_fields)
            elif (key in SETUP_ARGUMENT_SPEC and key not in mapped) or key == "dnsserver" or re.fullmatch(r"dns[0-9]+(host|gw)", key):
                fields[key] = value
        return fields

    def _run_post(self):
        # The diff of the whole system section would show the users with their password hashes, the authentication servers
        # with their secrets, the AutoConfigBackup password...: keep the fields the module manages
        for side in ("before", "after"):
            self.diff[side] = self._diff_fields(self.diff.get(side) or {})

    def _changed_params(self):
        """the options whose stored value changed, from the diff of the fields the module manages"""
        mapped_fields = self._mapped_fields()
        before = self.diff["before"]
        after = self.diff["after"]
        changed = set()
        for key in set(before) | set(after):
            if isinstance(before.get(key), dict) or isinstance(after.get(key), dict):
                bsection = before.get(key) or {}
                asection = after.get(key) or {}
                changed.update(mapped_fields[(key, field)] for field in set(bsection) | set(asection) if bsection.get(field) != asection.get(field))
            elif before.get(key) != after.get(key):
                slot = re.fullmatch(r"dns[0-9]+(host|gw)", key)
                if key == "dnsserver":
                    changed.add("dns_addresses")
                elif slot:
                    changed.add("dns_hostnames" if slot.group(1) == "host" else "dns_gateways")
                else:
                    changed.add(key)
        return changed

    def _update(self):
        """make the target pfsense reload: what the page of each changed setting runs on save"""
        changed = self._changed_params()
        for cmd in self.route_cmds:
            self.pfsense.delete_route(cmd)

        header = """
require_once("auth.inc");
require_once("filter.inc");
require_once("pfsense-utils.inc");
require_once("system_advanced_admin.inc");
$retval = 0;
"""
        cmd = header

        # What System > General Setup does on save. Each System > Advanced page restarts less, and only for its own settings.
        general_setup = bool(changed.intersection(GENERAL_SETUP_PARAMS))
        if general_setup:
            cmd += """$retval |= system_hostname_configure();
$retval |= system_hosts_generate();
$retval |= system_resolvconf_generate();
if (config_path_enabled('dnsmasq')) {
        $retval |= services_dnsmasq_configure();
} elseif (config_path_enabled('unbound')) {
        $retval |= services_unbound_configure();
}
$retval |= system_timezone_configure();
$retval |= system_ntp_configure();
"""
        if "dnsallowoverride" in changed:
            cmd += '$retval |= send_event("service reload dns");\n'

        # What System > User Manager > Settings does on save, for the settings that set_pam_auth() reads
        if changed.intersection(("authmode", "shellauth")):
            cmd += "$retval |= set_pam_auth();\n"

        # What System > Advanced > Networking and Firewall & NAT do when these change
        if "ipv6allow" in changed:
            cmd += "prefer_ipv4_or_ipv6();\n"
        if "maximumstates" in changed:
            cmd += "setup_loader_settings();\n"
        # The page kills filterdns when the alias resolve interval changes: the filter reload restarts it with the new
        # interval. The fragment limit and the reflection timeout need only the filter reload.
        if "aliasesresolveinterval" in changed:
            cmd += "if (isvalidpid(g_get('varrun_path') . '/filterdns.pid')) {\n    killbypid(g_get('varrun_path') . '/filterdns.pid');\n}\n"

        if changed.difference(NO_FILTER_RELOAD_PARAMS):
            cmd += "$retval |= filter_configure();\n"

        # What System > Advanced > Admin Access does when a login protection setting changes
        if changed.intersection(SSHGUARD_PARAMS):
            cmd += "system_sshguard_stop();$retval |= system_syslogd_start(true);\n"
        # Admin Access writes the boot loader settings and /etc/ttys, then makes init reload them
        if changed.intersection(CONSOLE_PARAMS):
            cmd += "console_configure();\n"
        # Admin Access restarts the DNS server for the DNS rebinding check. The General Setup steps above restart it already.
        if "nodnsrebindcheck" in changed and not general_setup:
            cmd += "if (config_path_enabled('dnsmasq')) {\n    $retval |= services_dnsmasq_configure();\n} elseif (config_path_enabled('unbound')) {\n"
            cmd += "    $retval |= services_unbound_configure();\n}\n"

        # What System > Advanced > Notifications and Miscellaneous do when these change. The state policy and the
        # gateway state killing need only the filter reload above.
        if "consolebell" in changed:
            cmd += "set_single_sysctl('kern.vt.enable_bell', '{0}');\n".format("0" if self.obj.get("consolebell") == "disabled" else "1")
        if changed.intersection(POWERD_PARAMS):
            cmd += "activate_powerd();\n"
        if changed.intersection(("crypto_hardware", "ipsec_mb")):
            cmd += "load_crypto();\n"
        if "thermal_hardware" in changed:
            cmd += "load_thermal_hardware();\n"

        # What System > Advanced > Admin Access does when an SSH setting changes, compared as sshd reads them: the enable and
        # agent forwarding flags by presence, the key only setting by value, and an empty port as no port (22).
        # restart_SSHD() stops the processes named sshd, then starts sshd again when it is enabled. The filter reload above
        # moves the anti-lockout rule to the new SSH port.
        ssh = self.diff["after"].get("ssh") or {}
        before_ssh = self.diff["before"].get("ssh") or {}
        if (
            ("enable" in ssh) != ("enable" in before_ssh)
            or ssh.get("sshdkeyonly") != before_ssh.get("sshdkeyonly")
            or ("sshdagentforwarding" in ssh) != ("sshdagentforwarding" in before_ssh)
            or (ssh.get("port") or None) != (before_ssh.get("port") or None)
        ):
            cmd += "restart_SSHD();\n"

        webgui = self.obj.get("webgui") or {}
        before_webgui = self.diff["before"].get("webgui") or {}
        # What System > Advanced > Admin Access does when the certificate, the port, the protocol, the number of processes,
        # the HTTP redirect, HSTS or OCSP stapling changes. pfSense reads an empty port as the default one. The filter reload
        # above moves the anti-lockout rule to the new port.
        if (
            webgui.get("ssl-certref") != before_webgui.get("ssl-certref")
            or (webgui.get("port") or None) != (before_webgui.get("port") or None)
            or changed.intersection(WEBGUI_RESTART_PARAMS)
        ):
            cmd += "restart_GUI();\n"

        # Nothing to apply, as for a session timeout: the web GUI reads it on each request
        if cmd == header:
            return (0, "", "")

        cmd += "if ($retval != 0) exit(1);\n"
        self.result["cmd"] = cmd
        return self.pfsense.phpshell(cmd)

    ##############################
    # Logging
    #
    @staticmethod
    def _get_obj_name():
        """return obj's name"""
        return "general"

    def _log_fields(self, before=None):
        """generate pseudo-CLI command fields parameters to create an obj"""
        bwebgui = self.diff["before"].get("webgui") or {}
        webgui = self.obj.get("webgui") or {}

        obj_before = self._prepare_dns_log(self.diff["before"])
        obj_after = self._prepare_dns_log(self.obj)

        values = ""
        values += self.format_updated_cli_field(self.obj, self.diff["before"], "hostname", add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(self.obj, self.diff["before"], "domain", add_comma=(values), log_none=False)

        values += self.format_updated_cli_field(obj_after, obj_before, "dns_addresses", add_comma=(values), log_none=True)
        values += self.format_updated_cli_field(obj_after, obj_before, "dns_hostnames", add_comma=(values), log_none=True)
        values += self.format_updated_cli_field(obj_after, obj_before, "dns_gateways", add_comma=(values), log_none=True)

        values += self.format_updated_cli_field(self.obj, self.diff["before"], "timezone", add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(self.obj, self.diff["before"], "timeservers", add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(self.obj, self.diff["before"], "language", add_comma=(values), log_none=False)

        values += self.format_updated_cli_field(self.obj, self.diff["before"], "dnsallowoverride", fvalue=self.fvalue_bool, add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(self.obj, self.diff["before"], "dnslocalhost", add_comma=(values), log_none=False)

        values += self.format_updated_cli_field(self.obj, self.diff["before"], "consolebell", add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(self.obj, self.diff["before"], "powerd_enable", fvalue=self.fvalue_bool, add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(self.obj, self.diff["before"], "powerd_ac_mode", add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(self.obj, self.diff["before"], "powerd_battery_mode", add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(self.obj, self.diff["before"], "powerd_normal_mode", add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(self.obj, self.diff["before"], "gw_down_kill_states", add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(self.obj, self.diff["before"], "statepolicy", add_comma=(values), log_none=False)
        for param in SSHGUARD_VALUES:
            values += self.format_updated_cli_field(self.obj, self.diff["before"], param, add_comma=(values), log_none=True)
        values += self.format_updated_cli_field(self.obj, self.diff["before"], "sshguard_whitelist", add_comma=(values), log_none=True)

        values += self.format_updated_cli_field(obj_after, obj_before, "webguicert", add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(webgui, bwebgui, "port", fname="webguiport", add_comma=(values), log_none=True)
        values += self.format_updated_cli_field(obj_after, obj_before, "webguicss", add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(webgui, bwebgui, "webguifixedmenu", fvalue=self.fvalue_bool, add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(webgui, bwebgui, "webguihostnamemenu", add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(webgui, bwebgui, "dashboardcolumns", add_comma=(values), log_none=False)

        values += self.format_updated_cli_field(webgui, bwebgui, "interfacessort", fvalue=self.fvalue_bool, add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(webgui, bwebgui, "dashboardavailablewidgetspanel", fvalue=self.fvalue_bool, add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(webgui, bwebgui, "systemlogsfilterpanel", fvalue=self.fvalue_bool, add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(webgui, bwebgui, "systemlogsmanagelogpanel", fvalue=self.fvalue_bool, add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(webgui, bwebgui, "statusmonitoringsettingspanel", fvalue=self.fvalue_bool, add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(webgui, bwebgui, "requirestatefilter", fvalue=self.fvalue_bool, add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(webgui, bwebgui, "webguileftcolumnhyper", fvalue=self.fvalue_bool, add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(webgui, bwebgui, "disablealiaspopupdetail", fvalue=self.fvalue_bool, add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(webgui, bwebgui, "roworderdragging", fvalue=self.fvalue_bool, add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(webgui, bwebgui, "logincss", add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(webgui, bwebgui, "loginshowhost", fvalue=self.fvalue_bool, add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(webgui, bwebgui, "nodnsrebindcheck", fvalue=self.fvalue_bool, add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(webgui, bwebgui, "nohttpreferercheck", fvalue=self.fvalue_bool, add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(webgui, bwebgui, "althostnames", add_comma=(values), log_none=True)
        values += self.format_updated_cli_field(self.obj, self.diff["before"], "ipv6allow", fvalue=self.fvalue_bool, add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(self.obj, self.diff["before"], "maximumstates", add_comma=(values), log_none=True)
        values += self.format_updated_cli_field(self.obj, self.diff["before"], "maximumfrags", add_comma=(values), log_none=True)
        values += self.format_updated_cli_field(self.obj, self.diff["before"], "aliasesresolveinterval", add_comma=(values), log_none=True)
        values += self.format_updated_cli_field(self.obj, self.diff["before"], "reflectiontimeout", add_comma=(values), log_none=True)
        values += self.format_updated_cli_field(self.obj, self.diff["before"], "ipsec_mb", fvalue=self.fvalue_bool, add_comma=(values), log_none=False)

        values += self.format_updated_cli_field(webgui, bwebgui, "protocol", fname="webguiproto", add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(webgui, bwebgui, "max_procs", add_comma=(values), log_none=False)
        for field in ("disablehttpredirect", "disablehsts", "ocsp-staple", "loginautocomplete", "quietlogin"):
            fname = field.replace("-", "_")
            values += self.format_updated_cli_field(webgui, bwebgui, field, fname=fname, fvalue=self.fvalue_bool, add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(webgui, bwebgui, "roaming", add_comma=(values), log_none=False)
        for field in ("noantilockout", "pagenamefirst"):
            values += self.format_updated_cli_field(webgui, bwebgui, field, fvalue=self.fvalue_bool, add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(self.obj, self.diff["before"], "enableserial", fvalue=self.fvalue_bool, add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(self.obj, self.diff["before"], "serialspeed", add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(self.obj, self.diff["before"], "primaryconsole", add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(
            self.obj, self.diff["before"], "disableconsolemenu", fvalue=self.fvalue_bool, add_comma=(values), log_none=False
        )
        values += self.format_updated_cli_field(webgui, bwebgui, "pwhash", add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(webgui, bwebgui, "auth_refresh_time", add_comma=(values), log_none=False)

        # An ssh element left without fields reads as text
        ssh = self.obj.get("ssh") if isinstance(self.obj.get("ssh"), dict) else {}
        bssh = self.diff["before"].get("ssh") if isinstance(self.diff["before"].get("ssh"), dict) else {}
        values += self.format_updated_cli_field(ssh, bssh, "enable", fname="ssh_enable", fvalue=self.fvalue_bool, add_comma=(values), log_none=False)
        values += self.format_updated_cli_field(ssh, bssh, "port", fname="ssh_port", add_comma=(values), log_none=True)
        values += self.format_updated_cli_field(
            dict(ssh_auth=self._ssh_auth(ssh)), dict(ssh_auth=self._ssh_auth(bssh)), "ssh_auth", add_comma=(values), log_none=False
        )
        values += self.format_updated_cli_field(
            ssh, bssh, "sshdagentforwarding", fname="ssh_agentforwarding", fvalue=self.fvalue_bool, add_comma=(values), log_none=False
        )

        return values

    @staticmethod
    def _ssh_auth(ssh):
        """the ssh_auth value of the stored sshdkeyonly: sshd reads any value but both as key only"""
        if "sshdkeyonly" not in ssh:
            return "password_or_key"
        return "password_and_key" if ssh["sshdkeyonly"] == "both" else "key_only"

    def _prepare_dns_log(self, obj):
        """construct dict for logging"""
        ret = dict()
        webgui = obj.get("webgui") or {}

        ret["webguicss"] = webgui["webguicss"].replace(".css", "") if "webguicss" in webgui else None

        ret["dns_addresses"] = " ".join(self._dns_addresses(obj)) or None
        for param, suffix in (("dns_hostnames", "host"), ("dns_gateways", "gw")):
            slots = self._dns_slots(obj, suffix)
            last = max((index for index, value in slots.items() if value and value != "none"), default=0)
            ret[param] = " ".join(slots.get(index) or "none" for index in range(1, last + 1)) or None
        return ret


def main():
    module = AnsibleModule(argument_spec=SETUP_ARGUMENT_SPEC, supports_check_mode=True)

    pfmodule = PFSenseSetupModule(module)
    pfmodule.run(module.params)
    pfmodule.commit_changes()


if __name__ == "__main__":
    main()
