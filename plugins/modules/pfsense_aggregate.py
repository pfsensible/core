#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Orion Poplawski <orion@nwra.com>
# Copyright: (c) 2018, Frederic Bor <frederic.bor@wanadoo.fr>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

ANSIBLE_METADATA = {"metadata_version": "1.1", "status": ["preview"], "supported_by": "community"}

DOCUMENTATION = """
---
module: pfsense_aggregate
version_added: 0.1.0
author: Frederic Bor (@f-bor)
short_description: Manage multiple pfSense configuration entries in one task
description:
  - Manage pfSense firewall aliases, rules, rule separators, NAT rules, interfaces, VLANs, DHCP static mappings and virtual IPs in one task.
notes:
  - aggregated_* use the same options definitions than pfsense corresponding module
attributes:
  check_mode:
    description: Predict changes without saving or applying the configuration.
    support: full
  diff_mode:
    description: Show the managed configuration before and after the task.
    support: full
options:
  aggregated_aliases:
    description: Dict of aliases to apply on the target
    required: False
    type: list
    elements: dict
    suboptions:
      name:
        description: The name of the alias
        required: true
        type: str
      state:
        description: State in which to leave the alias
        choices: [ "present", "absent" ]
        default: present
        type: str
      type:
        description: The type of the alias
        choices: [ "host", "network", "port", "urltable", "urltable_ports" ]
        type: str
      address:
        description: The address of the alias for `host`, `network` or `port` types. Use a space separator for multiple values
        default: null
        type: str
      url:
        description: The URL of the alias for `urltable` or `urltable_ports` types. Use a space separator for multiple values
        default: null
        type: str
      descr:
        description: The description of the alias
        default: null
        type: str
      detail:
        description: The descriptions of the items. Use || separator between items
        default: null
        type: str
      updatefreq:
        description: Update frequency in days for urltable
        default: null
        type: int
  aggregated_dhcp_statics:
    description: Dict of DHCP static mappings to apply on the target
    required: False
    type: list
    elements: dict
    version_added: 0.8.0
    suboptions:
      name:
        description: The client name identifier.  At least one of I(name) or I(macaddr) is required.
        type: str
        aliases:
          - cid
      netif:
        description: The network interface.  This defaults to the only enabled DHCP interface if there is only one.
        type: str
      macaddr:
        description: The mac address.  At least one of I(name) or I(macaddr) is required.
        type: str
      ipaddr:
        description: The IP address
        type: str
      hostname:
        description: The hostname
        type: str
      descr:
        description: The description
        type: str
      earlydnsregpolicy:
        description:
          - Early registration of the mapping in the DNS Resolver, with the Kea backend. V(default) follows the policy of the
            DHCP server.
          - When not set, the current setting is left unchanged.
        type: str
        choices: [ 'default', 'enable', 'disable' ]
      filename:
        description: The filename
        type: str
      rootpath:
        description: The root path
        type: str
      defaultleasetime:
        description: The default lease time
        type: str
      maxleasetime:
        description: The max lease time
        type: str
      gateway:
        description: The gateway
        type: str
      domain:
        description: The domain
        type: str
      winsserver:
        description: The WINS server
        type: list
        elements: str
      dnsserver:
        description: The dns server
        type: list
        elements: str
      ntpserver:
        description: The ntpserver
        type: list
        elements: str
      domainsearchlist:
        description: The domain search list servers
        type: str
      ddnsdomain:
        description: The ddns domain
        type: str
      ddnsdomainprimary:
        description: The ddns primary domain
        type: str
      ddnsdomainsecondary:
        description: The ddns secondary domain
        type: str
      ddnsdomainkeyname:
        description: The ddns domain key name
        type: str
      ddnsdomainkeyalgorithm:
        description: The ddns key algorithm
        type: str
        choices: [ 'hmac-md5', 'hmac-sha1', 'hmac-sha224', 'hmac-sha256', 'hmac-sha384', 'hmac-sha512' ]
      ddnsdomainkey:
        description: The ddns domain key
        type: str
      tftp:
        description: The TFTP server
        type: str
      ldap:
        description: The ldap server
        type: str
      nextserver:
        description: The next server
        type: str
      filename32:
        description: The filename for 32bits
        type: str
      filename64:
        description: The filename for 64bits
        type: str
      filename32arm:
        description: The filename for 32arm
        type: str
      filename64arm:
        description: The filename for 64arm
        type: str
      uefihttpboot:
        description: UEFI HTTPBoot URL
        type: str
      numberoptions:
        description:
          - Additional BOOTP/DHCP options, with the ISC backend. See M(pfsensible.core.pfsense_dhcp_static).
          - When not set, or with an empty list, the options are removed.
        type: list
        elements: dict
        suboptions:
          number:
            description: Option number, from 1 to 254.
            type: int
            required: true
          type:
            description: Type of the value.
            type: str
            default: text
            choices: [ 'text', 'string', 'boolean', 'unsigned integer 8', 'unsigned integer 16', 'unsigned integer 32',
                       'signed integer 8', 'signed integer 16', 'signed integer 32', 'ip-address' ]
          value:
            description: Value of the option.
            type: str
            default: ''
      custom_kea_config:
        description:
          - JSON object merged into the reservation of the mapping in the Kea DHCPv4 configuration, with the Kea backend.
          - An empty dictionary clears it. When not set, the current setting is left unchanged.
        type: dict
      arp_table_static_entry:
        description: Create an ARP Table Static Entry for this MAC & IP Address pair
        type: bool
        required: false
        default: false
      state:
        description: State in which to leave the configuration
        default: present
        choices: [ "present", "absent" ]
        type: str
  aggregated_interfaces:
    description:
      - Interfaces to apply on the target.
      - Configure an upstream IPv6 interface before any interfaces that track it in this list.
    required: False
    type: list
    elements: dict
    suboptions:
      state:
        description: State in which to leave the interface.
        choices: [ "present", "absent" ]
        default: present
        type: str
      descr:
        description: Description (name) for the interface.
        required: true
        type: str
      interface:
        description:
          - Network port to which to assign the interface.
          - For PPPoE, specify the underlying Ethernet or VLAN device, or an existing PPPoE device such as C(pppoe0).
        type: str
      interface_descr:
        description: Network port descr to which assign the interface.
        type: str
      enable:
        description: Enable interface.
        default: no
        type: bool
      ipv4_type:
        description: IPv4 Configuration Type.
        choices: [ "none", "static", "dhcp", "pppoe" ]
        default: 'none'
        type: str
      pppoe_username:
        description:
          - ISP login username. Requires O(aggregated_interfaces.ipv4_type=pppoe).
          - Required when creating a PPPoE link. Omit to keep the saved username on an existing link.
        type: str
        version_added: 0.8.0
      pppoe_password:
        description:
          - ISP login password. Requires O(aggregated_interfaces.ipv4_type=pppoe).
          - Required when creating a PPPoE link. Omit to keep the saved password on an existing link.
        type: str
        version_added: 0.8.0
      ipv6_type:
        description: IPv6 configuration type.
        choices: [ "none", "static", "slaac", "dhcp6", "6rd", "6to4", "track_interface" ]
        default: 'none'
        type: str
      dhcp6_prefix_delegation_size:
        description:
          - Prefix length requested from the DHCPv6 server, between 48 and 64 inclusive.
          - Use V(none) to disable prefix delegation. When omitted, keeps the existing setting or uses no delegation for a new DHCP6 configuration.
          - Requires O(aggregated_interfaces.ipv6_type=dhcp6).
        choices: [ "none", "48", "49", "50", "51", "52", "53", "54", "55", "56", "57", "58", "59", "60", "61", "62", "63", "64" ]
        type: str
        version_added: 0.8.0
      dhcp6_use_ipv4:
        description:
          - Use IPv4 connectivity as the parent interface for DHCPv6 requests.
          - Requires O(aggregated_interfaces.ipv6_type=dhcp6). Omit to keep the existing setting.
        type: bool
        version_added: 0.8.0
      dhcp6_prefix_only:
        description:
          - Request a delegated prefix without requesting an IPv6 address for this interface.
          - Requires O(aggregated_interfaces.ipv6_type=dhcp6). Omit to keep the existing setting.
        type: bool
        version_added: 0.8.0
      dhcp6_send_prefix_hint:
        description:
          - Send the configured prefix delegation size as a hint to the DHCPv6 server.
          - Requires O(aggregated_interfaces.ipv6_type=dhcp6) and a numeric delegation size. Omit to keep the existing setting while delegation is enabled.
        type: bool
        version_added: 0.8.0
      dhcp6_without_ra:
        description:
          - Start DHCPv6 without waiting for a router advertisement.
          - Requires O(aggregated_interfaces.ipv6_type=dhcp6). Omit to keep the existing setting.
        type: bool
        version_added: 0.8.0
      dhcp6_vlan_priority:
        description:
          - Set the 802.1p priority for outgoing DHCPv6 traffic on a VLAN, from V(bk) (0) to V(nc) (7).
          - Use V(none) to disable priority tagging. Requires O(aggregated_interfaces.ipv6_type=dhcp6). Omit to keep the existing setting.
        choices: [ "none", "bk", "be", "ee", "ca", "vi", "vo", "ic", "nc" ]
        type: str
        version_added: 0.8.0
      ipv6_6rd_prefix:
        description: ISP-provided IPv6 network in CIDR notation. Required for O(aggregated_interfaces.ipv6_type=6rd).
        type: str
        version_added: 0.8.0
      ipv6_6rd_border_relay:
        description: IPv4 address of the ISP's 6rd border relay. Required for O(aggregated_interfaces.ipv6_type=6rd).
        type: str
        version_added: 0.8.0
      ipv6_6rd_ipv4_prefixlen:
        description:
          - Number of leading IPv4 address bits common to the ISP's 6rd domain, from 0 to 32.
          - Defaults to V(0), which embeds the entire IPv4 address. Requires O(aggregated_interfaces.ipv6_type=6rd).
        type: int
        version_added: 0.8.0
      ipv6_interface:
        description:
          - Assigned interface name or pfSense interface ID of the DHCP6, 6rd, or 6to4 upstream interface.
          - Required for O(aggregated_interfaces.ipv6_type=track_interface).
        type: str
        version_added: 0.8.0
      ipv6_prefix_id:
        description:
          - Subnet ID within the tracked interface's delegated prefix, as a decimal integer.
          - Defaults to V(0). Requires O(aggregated_interfaces.ipv6_type=track_interface).
        type: int
        version_added: 0.8.0
      mac:
        description:
          - Used to modify ("spoof") the MAC address of this interface.
          - As in the web GUI, it is stored in lower case, with colons.
        required: false
        type: str
      mtu:
        description: Maximum transmission unit. Must be between 576 and 9000, or between 1280 and 8192 on a GIF tunnel.
        required: false
        type: int
      mss:
        description: MSS clamping for TCP connections. Must be between 576 and 65535.
        required: false
        type: int
      speed_duplex:
        description: Set speed and duplex mode for this interface.
        required: false
        default: autoselect
        type: str
      ipv4_address:
        description: IPv4 Address.
        required: false
        type: str
      ipv4_prefixlen:
        description: IPv4 subnet prefix length.
        required: false
        default: 24
        type: int
      ipv4_gateway:
        description: Name of the upstream IPv4 gateway for this interface.
        required: false
        type: str
      ipv4_gateway_address:
        description:
          - IPv4 address to assign to the gateway named by O(aggregated_interfaces.ipv4_gateway).
          - Creates the gateway if needed or updates its address. Requires O(aggregated_interfaces.ipv4_type=static).
        type: str
        version_added: 0.8.0
      ipv6_address:
        description: IPv6 Address.
        required: false
        type: str
      ipv6_prefixlen:
        description: IPv6 subnet prefix length.
        required: false
        default: 128
        type: int
      ipv6_gateway:
        description: Name of the upstream IPv6 gateway for this interface.
        required: false
        type: str
      ipv6_gateway_address:
        description:
          - IPv6 address to assign to the gateway named by O(aggregated_interfaces.ipv6_gateway).
          - Creates the gateway if needed or updates its address. Requires O(aggregated_interfaces.ipv6_type=static).
        type: str
        version_added: 0.8.0
      blockpriv:
        description: Blocks traffic from IP addresses that are reserved for private networks.
        required: false
        type: bool
      blockbogons:
        description: Blocks traffic from reserved IP addresses (but not RFC 1918) or not yet assigned by IANA.
        required: false
        type: bool
      slaacusev4iface:
        description: IPv6 will use the IPv4 connectivity link (PPPoE). Only used when ipv6_type is slaac.
        required: false
        type: bool
        version_added: 0.6.2
  aggregated_nat_outbounds:
    description: Dict of nat_outbound rules to apply on the target
    required: False
    type: list
    elements: dict
    suboptions:
      descr:
        description: The name of the nat rule
        required: true
        default: null
        type: str
      disabled:
        description: Is the rule disabled
        default: false
        type: bool
      nonat:
        description: This option will disable NAT for traffic matching this rule and stop processing Outbound NAT rules
        default: false
        type: bool
      interface:
        description: The interface for the rule
        required: false
        type: str
      ipprotocol:
        description: The Internet Protocol version this rule applies to.
        default: inet46
        choices: [ "inet", "inet46", "inet6" ]
        type: str
      protocol:
        description: Which protocol this rule should match.
        default: any
        choices: [ "any", "tcp", "udp", "tcp/udp", "icmp", "esp", "ah", "gre", "ipv6", "igmp", "carp", "pfsync" ]
        type: str
      source:
        description: The matching source address, in {any,(self),ALIAS,NETWORK}[:port] format.
        required: false
        default: null
        type: str
      destination:
        description: The matching destination address, in {any,ALIAS,NETWORK}[:port] format.
        required: false
        default: null
        type: str
      invert:
        description: Invert the sense of the destination match.
        default: false
        type: bool
      address:
        description: The translated to address, in {ALIAS,NETWORK}[:port] format. Leave address part empty to use interface address.
        required: false
        default: null
        type: str
      poolopts:
        description: When an address pool is used, there are several options available that control how NAT translations happen on the pool.
        default: ""
        choices: [ "", "round-robin", "round-robin sticky-address", "random", "random sticky-address", "source-hash", "bitmask" ]
        type: str
      source_hash_key:
        description: >
            The key that is fed to the hashing algorithm in hex format, preceeded by "0x", or any string.
            A non-hex string is hashed using md5 to a hexadecimal key. Defaults to a randomly generated value.
        required: false
        default: ''
        type: str
      staticnatport:
        description: Do not randomize source port
        default: false
        type: bool
      nosync:
        description: >
            Prevents the rule on Master from automatically syncing to other CARP members.
            This does NOT prevent the rule from being overwritten on Slave.
        default: false
        type: bool
      state:
        description: State in which to leave the rule
        default: present
        choices: [ "present", "absent" ]
        type: str
      after:
        description: Rule to go after, or "top"
        type: str
      before:
        description: Rule to go before, or "bottom"
        type: str
  aggregated_nat_port_forwards:
    description: Dict of nat_port_forward rules to apply on the target
    required: False
    type: list
    elements: dict
    suboptions:
      descr:
        description: The name of the nat rule
        required: true
        default: null
        type: str
      disabled:
        description: Is the rule disabled
        default: false
        type: bool
      nordr:
        description: Disable redirection for traffic matching this rule
        default: false
        type: bool
      interface:
        description: The interface for the rule
        required: false
        type: str
      ipprotocol:
        description: The IP protocol
        default: inet
        choices: [ "inet", "inet6" ]
        type: str
      protocol:
        description: Which protocol this rule should match.
        default: tcp
        choices: [ "tcp", "udp", "tcp/udp", "icmp", "esp", "ah", "gre", "ipv6", "igmp", "pim", "ospf" ]
        type: str
      source:
        description: The source address, in [!]{IP,HOST,ALIAS,any,IP:INTERFACE,NET:INTERFACE}[:port] format.
        default: null
        type: str
      source_port:
        description:
          - Source port to match. Accepts a port number, a port alias, or an inclusive range in C(first-last) format.
          - Overrides any port supplied with the source address. Use with C(tcp), C(udp), or C(tcp/udp).
        type: str
        version_added: 0.8.0
      destination:
        description: The destination address, in [!]{IP,HOST,ALIAS,any,IP:INTERFACE,NET:INTERFACE}[:port] format.
        default: null
        type: str
      destination_port:
        description:
          - Incoming destination port to match. Accepts a port number, a port alias, or an inclusive range in C(first-last) format.
          - Overrides any port supplied with the destination address. Use with C(tcp), C(udp), or C(tcp/udp).
          - Set the translated port using the target address.
        type: str
        version_added: 0.8.0
      target:
        description:
          - The redirect target address or host alias, optionally followed by a colon and a port number or port alias.
          - For a numeric incoming port range, specify the first translated port or an inclusive C(first-last) range of the same size.
          - The incoming ports can be set with C(destination_port) or in the destination address.
        required: false
        default: null
        type: str
      natreflection:
        description: Allows NAT reflection to be enabled or disabled on a per-port forward basis.
        default: system-default
        choices: [ "system-default", "enable", "purenat", "disable" ]
        type: str
      associated_rule:
        description: >
          Choose one of Add an associated filter rule gets updated when the port forward is updated,
          or Add an unassociated filter rule, or pass which passes all traffic that matches the entry without having a firewall rule at all.
        default: associated
        choices: [ "associated", "unassociated", "pass", "none" ]
        type: str
      nosync:
        description: >
            Prevents the rule on Master from automatically syncing to other CARP members.
            This does NOT prevent the rule from being overwritten on Slave.
        default: false
        type: bool
      state:
        description: State in which to leave the rule
        default: present
        choices: [ "present", "absent" ]
        type: str
      after:
        description: Rule to go after, or "top"
        type: str
      before:
        description: Rule to go before, or "bottom"
        type: str
  aggregated_rules:
    description: List of rules to apply. Omitted settings retain their values on existing rules.
    required: False
    type: list
    elements: dict
    suboptions:
      name:
        description: The name the rule
        required: true
        type: str
      action:
        description: The action of the rule. New rules default to C(pass).
        choices: [ 'pass', 'block', 'match', 'reject' ]
        type: str
      state:
        description: State in which to leave the rule
        default: present
        choices: [ "present", "absent" ]
        type: str
      disabled:
        description: Whether the rule is disabled. New rules are enabled by default.
        type: bool
      interface:
        description:
          - The interface name or description for the rule.
          - For floating rules, you can also provide a list or a comma-separated string of interfaces, or use V(any) to apply to all interfaces.
        required: true
        type: raw
      floating:
        description: Whether the rule is floating. Omit for interface rules.
        type: bool
      direction:
        description: Direction the floating rule applies to. Required when creating a floating rule.
        choices: [ "any", "in", "out" ]
        type: str
      ipprotocol:
        description: The IP protocol. New rules default to C(inet).
        choices: [ "inet", "inet46", "inet6" ]
        type: str
      protocol:
        description:
          - The protocol. Set to C(any) to match any protocol, which is the default for new rules.
          - Switching to a protocol that does not support ports clears existing ports.
        choices: [ 'any', 'tcp', 'udp', 'tcp/udp', 'icmp', 'igmp', 'ospf', 'esp', 'ah', 'gre', 'pim', 'sctp', 'pfsync', 'carp' ]
        type: str
      source:
        description: The source address, in [!]{IP,HOST,ALIAS,any,(self),IP:INTERFACE,NET:INTERFACE} format. Required when creating a rule.
        type: str
      source_port:
        description:
          - Source port or port range specification.
          - This can either be a alias or a port number.
          - An inclusive range can also be specified using C(first-last). Set to C(any) to clear the port.
        type: str
      destination:
        description: The destination address, in [!]{IP,HOST,ALIAS,any,(self),IP:INTERFACE,NET:INTERFACE} format. Required when creating a rule.
        type: str
      destination_port:
        description:
          - Destination port or port range specification.
          - This can either be a alias or a port number.
          - An inclusive range can also be specified using C(first-last). Set to C(any) to clear the port.
        type: str
      log:
        description: Log packets matched by rule
        type: bool
      after:
        description: Rule to go after, or C(top)
        type: str
      before:
        description: Rule to go before, or C(bottom)
        type: str
      tcpflags_any:
        description: Allow TCP packets with any flags set.
        type: bool
      statepolicy:
        description: >
            State policy. Optionally overrides the default state policy behavior to force a specific policy for connections matching this rule. Only effective
            when rules keep state. The global default policy option is located at System > Advanced, Firewall & NAT tab.
        choices: ["", "if-bound", "floating"]
        type: str
        version_added: 0.8.0
      statetype:
        description: State type. New rules default to C(keep state).
        choices: ["keep state", "sloppy state", "synproxy state", "none"]
        type: str
      queue:
        description: QoS default queue. Set to an empty string to clear.
        type: str
      ackqueue:
        description: QoS acknowledge queue. Set to an empty string to clear.
        type: str
      in_queue:
        description: Limiter queue for incoming traffic. Set to an empty string to clear.
        type: str
      out_queue:
        description: Limiter queue for outgoing traffic. Set to an empty string to clear.
        type: str
      queue_error:
        description: Raise an error if a specified queue is missing
        type: bool
        default: True
      gateway:
        description: Set to C(default) to use the system routing table, the default for new rules. Choose a gateway to use policy-based routing.
        type: str
      tracker:
        description: Rule tracking ID. Defaults to timestamp of rule creation.
        type: str
      icmptype:
        description:
          - One or more of these ICMP subtypes may be specified, separated by comma, or C(any) for all of them.
          - The types must match the IP protocol. New ICMP rules default to C(any).
          - althost, dataconv, echorep, echoreq, fqdnrep, fqdnreq, groupqry, grouprep, groupterm, inforep, inforeq, ipv6-here,
          - ipv6-where, listendone, listenrep, listqry, maskrep, maskreq, mobredir, mobregrep, mobregreq, mtrace, mtraceresp,
          - neighbradv, neighbrsol, niqry, nirep, paramprob, photuris, redir, routeradv, routersol, routrrenum, skip, squench,
          - timerep, timereq, timex, toobig, trace, unreach, wrurep, wrureq
        type: str
      sched:
        description: Schedule for when the rule is active. Set to an empty string to clear.
        required: False
        type: str
      quick:
        description: Apply the action of a floating rule immediately. Set to V(false) to clear. New rules default to V(false).
        type: bool
      max_src_conn:
        description:
          - Maximum established connections per source host on a stateful pass rule using V(tcp) or V(tcp/udp).
          - Set to V(0) to clear.
        type: int
        version_added: 0.8.0
      max_src_states:
        description:
          - Maximum state entries per source host on a stateful pass rule.
          - Set to V(0) to clear.
        type: int
        version_added: 0.8.0
      max_src_nodes:
        description:
          - Maximum unique source hosts on a stateful pass rule.
          - Set to V(0) to clear.
        type: int
        version_added: 0.8.0
      max_src_conn_rate:
        description:
          - Maximum new connections from one source host per interval on a stateful pass rule using V(tcp) or V(tcp/udp).
          - Requires C(max_src_conn_rates) on the resulting rule. Set both to V(0) to clear.
        type: int
        version_added: 0.8.0
      max_src_conn_rates:
        description:
          - Interval in seconds for C(max_src_conn_rate).
          - Requires C(max_src_conn_rate) on the resulting rule. Set both to V(0) to clear.
        type: int
        version_added: 0.8.0
      statetimeout:
        description:
          - State timeout in seconds on a stateful pass rule.
          - Set to V(0) to clear.
        type: int
        version_added: 0.8.0
  aggregated_rule_separators:
    description: Dict of rule separators to apply on the target
    required: False
    type: list
    elements: dict
    suboptions:
      name:
        description: The name of the separator
        required: true
        type: str
      state:
        description: State in which to leave the separator
        choices: [ "present", "absent" ]
        default: present
        type: str
      interface:
        description: The interface for the separator
        type: str
      floating:
        description: Is the rule on floating tab
        type: bool
      after:
        description: Rule to go after, or "top"
        type: str
      before:
        description: Rule to go before, or "bottom"
        type: str
      color:
        description: The separator's color
        default: info
        choices: [ 'info', 'warning', 'danger', 'success' ]
        type: str
  aggregated_vlans:
    description: Dict of VLANs to apply on the target
    required: False
    type: list
    elements: dict
    suboptions:
      vlan_id:
        description: The VLAN tag. Must be between 1 and 4094.
        required: true
        type: int
      interface:
        description: The interface on which to declare the VLAN. Friendly name (assignments) can be used.
        required: true
        type: str
      priority:
        description: 802.1Q VLAN Priority code point. Must be between 0 and 7.
        required: false
        type: int
      descr:
        description: The description of the VLAN
        default: ''
        type: str
      state:
        description: State in which to leave the VLAN
        choices: [ "present", "absent" ]
        default: present
        type: str
  aggregated_virtual_ip_aliases:
    description:
      - IP Alias virtual IPs to configure.
      - Aliases can reference a CARP VIP declared in the same task. Delete stacked aliases and their CARP VIP in the same task by marking both absent.
    type: list
    elements: dict
    version_added: 0.8.0
    suboptions:
      address:
        description: IPv4 or IPv6 address with prefix length. The prefix is optional for deletion.
        type: str
        required: true
      interface:
        description:
          - Assigned interface name or description, C(lo0) for localhost, or the address or description of a CARP VIP of the same address family.
          - Required when the alias is present.
        type: str
      descr:
        description: Description of the VIP.
        type: str
      state:
        description: Whether the VIP should exist.
        type: str
        choices: [present, absent]
        default: present
  aggregated_virtual_ip_carps:
    description:
      - CARP virtual IPs to configure before IP Alias VIPs are activated.
    type: list
    elements: dict
    version_added: 0.8.0
    suboptions:
      address:
        description: IPv4 or IPv6 address with prefix length. The prefix is optional for deletion.
        type: str
        required: true
      interface:
        description: Assigned interface name or description. Required when the CARP VIP is present.
        type: str
      vhid:
        description: Virtual host ID from 1 to 255. Required when the CARP VIP is present.
        type: int
      password:
        description: Shared CARP password. Required for creation. Omit it to keep the stored password.
        type: str
      advbase:
        description: Advertisement base interval in seconds, from 1 to 254.
        type: int
        default: 1
      advskew:
        description: Advertisement skew in units of 1/256 second, from 0 to 254.
        type: int
        default: 0
      descr:
        description: Description of the VIP.
        type: str
      state:
        description: Whether the VIP should exist.
        type: str
        choices: [present, absent]
        default: present
  order_rules:
    description: rules will be generated following the playbook order
    required: False
    default: False
    type: bool
  purge_aliases:
    description: delete all the aliases that are not defined into aggregated_aliases
    required: False
    default: False
    type: bool
  purge_dhcp_statics:
    description:
      - delete all the DHCP static mappings of every enabled DHCP server that are not defined into aggregated_dhcp_statics
      - only applies when aggregated_dhcp_statics is given; an empty list deletes them all
    required: False
    default: False
    type: bool
    version_added: 0.8.0
  purge_interfaces:
    description: delete all the interfaces that are not defined into aggregated_interfaces
    required: False
    default: False
    type: bool
  purge_nat_outbounds:
    description: delete all the nat_outbound rules that are not defined into aggregated_nat_outbounds
    required: False
    default: False
    type: bool
  purge_nat_port_forwards:
    description: delete all the nat_port_forward rules that are not defined into aggregated_nat_port_forwards
    required: False
    default: False
    type: bool
  purge_rules:
    description: delete all the rules that are not defined into aggregated_rules
    required: False
    default: False
    type: bool
  purge_rule_separators:
    description: delete all the rule separators that are not defined into aggregated_rule_separators
    required: False
    default: False
    type: bool
  purge_virtual_ips:
    description:
      - Delete undeclared CARP and IP Alias virtual IPs on the selected interfaces.
      - Applies when either VIP list is supplied. Pass an empty list to purge all managed VIPs in scope.
      - A CARP VIP is kept while another VIP still uses it.
    default: false
    type: bool
    version_added: 0.8.0
  purge_vlans:
    description: delete all the VLANs that are not defined into aggregated_vlans
    required: False
    default: False
    type: bool
  interface_filter:
    description:
      - Only manage rules, rule separators, NAT rules and virtual IPs on the specified interfaces (separated by spaces).
      - Use C(floating) for the entire floating tab, or C(floating:INTERFACE) for floating rules assigned only to INTERFACE.
      - A scoped floating selector applies listed floating separators and leaves floating separator purging disabled.
      - For virtual IPs, use assigned interface names or descriptions, or C(lo0) for loopback. A stacked alias uses its CARP parent's interface.
      - VIP deletions use the saved interface. To move a VIP, include both the saved and requested interfaces.
    required: False
    type: str
  ignored_aliases:
    description: aliases that will be ignored (won't be auto deleted)
    required: False
    default: []
    type: list
    elements: str
  ignored_rules:
    description: rules that will be ignored (won't be auto deleted)
    required: False
    default: []
    type: list
    elements: str
"""

EXAMPLES = """
- name: "Setup two VLANs, three aliases, six rules, four separators, and delete everything else"
  pfsense_aggregate:
    purge_aliases: true
    purge_rules: true
    purge_rule_separators: true
    purge_vlans: true
    aggregated_aliases:
      - { name: port_ssh, type: port, address: 22, state: present }
      - { name: port_http, type: port, address: 80, state: present }
      - { name: port_https, type: port, address: 443, state: present }
    aggregated_rules:
      - { name: "allow_all_ssh", source: any, destination: "any:port_ssh", protocol: tcp, interface: lan, state: present }
      - { name: "allow_all_http", source: any, destination: "any:port_http", protocol: tcp, interface: lan, state: present }
      - { name: "allow_all_https", source: any, destination: "any:port_https", protocol: tcp, interface: lan, state: present }
      - { name: "allow_all_ssh", source: any, destination: "any:port_ssh", protocol: tcp, interface: wan, state: present }
      - { name: "allow_all_http", source: any, destination: "any:port_http", protocol: tcp, interface: wan, state: present }
      - { name: "allow_all_https", source: any, destination: "any:port_https", protocol: tcp, interface: wan, state: present }
    aggregated_rule_separators:
      - { name: "SSH", interface: lan, state: present, before: allow_all_ssh }
      - { name: "HTTP", interface: lan, state: present, before: allow_all_http }
      - { name: "SSH", interface: wan, state: present, before: allow_all_ssh }
      - { name: "HTTP", interface: wan, state: present, before: allow_all_http }
    aggregated_vlans:
      - { descr: voice, vlan_id: 100, interface: mvneta0, state: present }
      - { descr: video, vlan_id: 200, interface: mvneta0, state: present }

- name: "Setup DHCP static mappings on two interfaces in a single module call"
  pfsense_aggregate:
    aggregated_dhcp_statics:
      - { name: printer, netif: lan, macaddr: "aa:bb:cc:dd:ee:01", ipaddr: 192.168.1.10 }
      - { name: nas, netif: lan, macaddr: "aa:bb:cc:dd:ee:02", ipaddr: 192.168.1.11, hostname: nas }
      - { name: camera, netif: opt1, macaddr: "aa:bb:cc:dd:ee:03", ipaddr: 10.0.0.20 }
      - { name: old_laptop, netif: lan, state: absent }

- name: Activate a CARP VIP together with its stacked aliases
  pfsense_aggregate:
    aggregated_virtual_ip_carps:
      - address: 192.0.2.11/24
        interface: lan
        vhid: 11
        password: "{{ vault_carp_password }}"
        descr: LAN gateway
    aggregated_virtual_ip_aliases:
      - address: 192.0.2.12/24
        interface: LAN gateway
      - address: 192.0.2.13/24
        interface: 192.0.2.11
"""

RETURN = """
result_aliases:
    description: the set of aliases commands that would be pushed to the remote device (if pfSense had a CLI)
    returned: success
    type: list
    sample: ["create alias 'adservers', type='host', address='10.0.0.1 10.0.0.2'", "update alias 'one_host' set address='10.9.8.7'", "delete alias 'one_alias'"]
result_dhcp_statics:
    description: the set of DHCP static mappings commands that would be pushed to the remote device (if pfSense had a CLI)
    returned: success
    type: list
    sample: ["create dhcp_static 'printer', macaddr='aa:bb:cc:dd:ee:01', ipaddr='192.168.1.10'", "delete dhcp_static 'old_laptop' on 'lan'"]
result_interfaces:
    description: the set of interfaces commands that would be pushed to the remote device (if pfSense had a CLI)
    returned: success
    type: list
    sample: ["create interface 'VOICE', port='mvneta1.100'", "create interface 'VIDEO', port='mvneta1.200'"]
result_nat_oubounds:
    description: the set of nat outbounds commands that would be pushed to the remote device (if pfSense had a CLI)
    returned: success
    type: list
    sample: ["create nat_outbound 'NAT outbound traffic', interface='wan', source='any', destination='any'", "delete nat_outbound 'NAT outbound traffic'"]
result_nat_port_forwards:
    description: the set of nat port forwards commands that would be pushed to the remote device (if pfSense had a CLI)
    returned: success
    type: list
    sample: ["create nat_port_forward 'ssh', interface='wan', source='any', destination='any:22', target='1.2.3.4:22', associated_rule='pass'"]
result_rules:
    description: the set of rules commands that would be pushed to the remote device (if pfSense had a CLI)
    returned: success
    type: list
    sample:
      - "create rule 'allow_all_ssh', source='any', destination='any:port_ssh', protocol='tcp', interface='lan'"
      - "update rule 'allow_all_http' set destination='any:port_http'"
      - "delete rule 'allow_all'"
result_separators:
    description: the set of separators commands that would be pushed to the remote device (if pfSense had a CLI)
    returned: success
    type: list
    sample: ["create rule_separator 'SSH', interface='lan', color='info'", "update rule_separator 'SSH' set color='warning'", "delete rule_separator 'SSH'"]
result_vlans:
    description: the set of commands that would be pushed to the remote device (if pfSense had a CLI)
    returned: success
    type: list
    sample: ["create vlan 'mvneta.100', descr='voice', priority='5'", "update vlan 'mvneta.100', set priority='6'", "delete vlan 'mvneta.100'"]
result_virtual_ip_aliases:
    description: Summary of changes made to IP Alias virtual IPs.
    returned: success
    type: list
    elements: str
    version_added: 0.8.0
result_virtual_ip_carps:
    description: Summary of changes made to CARP virtual IPs.
    returned: success
    type: list
    elements: str
    version_added: 0.8.0
diff:
    description:
      - Before and after snapshots of the aggregate configuration sections that changed.
      - Stored DDNS keys, NAT source hash keys and password fields are masked.
    returned: when diff mode is enabled and there are configuration differences
    type: dict
"""

from ipaddress import ip_address, ip_interface

from ansible_collections.pfsensible.core.plugins.module_utils.pfsense import PFSenseModule
from ansible_collections.pfsensible.core.plugins.module_utils.alias import PFSenseAliasModule, ALIAS_ARGUMENT_SPEC, ALIAS_MUTUALLY_EXCLUSIVE, ALIAS_REQUIRED_IF
from ansible_collections.pfsensible.core.plugins.module_utils.dhcp_static import (
    PFSenseDHCPStaticModule,
    DHCP_STATIC_ARGUMENT_SPEC,
    DHCP_STATIC_REQUIRED_IF,
    DHCP_STATIC_REQUIRED_ONE_OF,
)
from ansible_collections.pfsensible.core.plugins.module_utils.interface import (
    PFSenseInterfaceModule,
    INTERFACE_ARGUMENT_SPEC,
    INTERFACE_REQUIRED_IF,
    INTERFACE_MUTUALLY_EXCLUSIVE,
)
from ansible_collections.pfsensible.core.plugins.module_utils.nat_outbound import PFSenseNatOutboundModule, NAT_OUTBOUND_ARGUMENT_SPEC, NAT_OUTBOUND_REQUIRED_IF
from ansible_collections.pfsensible.core.plugins.module_utils.nat_port_forward import (
    PFSenseNatPortForwardModule,
    NAT_PORT_FORWARD_ARGUMENT_SPEC,
    NAT_PORT_FORWARD_REQUIRED_IF,
)
from ansible_collections.pfsensible.core.plugins.module_utils.rule import PFSenseRuleModule, RULE_ARGUMENT_SPEC
from ansible_collections.pfsensible.core.plugins.module_utils.rule_separator import (
    PFSenseRuleSeparatorModule,
    RULE_SEPARATOR_ARGUMENT_SPEC,
    RULE_SEPARATOR_REQUIRED_ONE_OF,
    RULE_SEPARATOR_MUTUALLY_EXCLUSIVE,
)
from ansible_collections.pfsensible.core.plugins.module_utils.vlan import PFSenseVlanModule, VLAN_ARGUMENT_SPEC
from ansible_collections.pfsensible.core.plugins.module_utils.virtual_ip import (
    MODE_ARGUMENT_SPEC,
    MODE_REQUIRED_IF,
    VIP_ARGUMENT_SPEC,
    PFSenseVirtualIPModule,
    resolve_vip_interface,
    vip_apply_cmds,
)

from ansible.module_utils.basic import AnsibleModule


class PFSenseModuleAggregate(object):
    """Manage a group of pfSense configuration entries."""

    def __init__(self, module):
        self.module = module
        self.pfsense = PFSenseModule(module)
        self.pfsense_aliases = PFSenseAliasModule(module, self.pfsense)
        self.pfsense_dhcp_statics = PFSenseDHCPStaticModule(module, self.pfsense)
        self.pfsense_interfaces = PFSenseInterfaceModule(module, self.pfsense)
        self.pfsense_nat_outbounds = PFSenseNatOutboundModule(module, self.pfsense)
        self.pfsense_nat_port_forwards = PFSenseNatPortForwardModule(module, self.pfsense)
        self.pfsense_rules = PFSenseRuleModule(module, self.pfsense)
        self.pfsense_rule_separators = PFSenseRuleSeparatorModule(module, self.pfsense)
        self.pfsense_vlans = PFSenseVlanModule(module, self.pfsense)
        self.vip_commands = {"ipalias": [], "carp": []}
        self.vip_changes = []
        self.defined_rules = dict()
        self.before = self._snapshot() if module._diff else None

    def _snapshot(self):
        """Capture managed entries in configuration order, including related gateways."""
        paths = {
            "aliases": "aliases/alias",
            "gateways": "gateways/gateway_item",
            "nat_outbounds": "nat/outbound/rule",
            "nat_port_forwards": "nat/rule",
            "rules": "filter/rule",
            "virtual_ips": "virtualip/vip",
            "vlans": "vlans/vlan",
        }
        to_dict = self.pfsense.element_to_dict
        snapshot = {key: [to_dict(elt) for elt in self.pfsense.get_elements(path)] for key, path in paths.items()}
        snapshot["interfaces"] = {elt.tag: to_dict(elt) for elt in self.pfsense.get_elements("interfaces/*")}
        snapshot["pppoe"] = [
            {field: elt.findtext(field) for field in ("if", "ports", "username", "password")}
            for elt in self.pfsense.get_elements("ppps/ppp")
            if elt.findtext("type") == "pppoe"
        ]
        snapshot["rule_separators"] = {elt.tag: to_dict(elt) for elt in self.pfsense.get_elements("filter/separator/*")}
        snapshot["dhcp_statics"] = {
            elt.tag: [to_dict(mapping) for mapping in elt.findall("staticmap")]
            for elt in self.pfsense.get_elements("dhcpd/*")
            if elt.find("staticmap") is not None
        }
        return snapshot

    @staticmethod
    def _redact_diff(value, replacements, field=""):
        if isinstance(value, dict):
            return {key: PFSenseModuleAggregate._redact_diff(item, replacements, key) for key, item in value.items()}
        if isinstance(value, list):
            return [PFSenseModuleAggregate._redact_diff(item, replacements, field) for item in value]
        if value and (field in ("ddnsdomainkey", "source_hash_key") or "password" in field or "passwd" in field):
            # Use the same placeholder for an unchanged value while showing secret-only changes.
            return replacements.setdefault(value, "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER ({0})".format(len(replacements) + 1))
        return value

    def _configuration_diff(self):
        after = self._snapshot()
        sections = [section for section in after if self.before[section] != after[section]]
        replacements = {}
        return {
            "before": self._redact_diff({section: self.before[section] for section in sections}, replacements),
            "after": self._redact_diff({section: after[section] for section in sections}, replacements),
        }

    def _update(self):
        # URL tables must exist and contain usable entries before any interface
        # or filter update can install rules referencing them.
        self.pfsense_aliases.initialize_url_tables()
        run = False
        cmd = 'require_once("filter.inc");\n'
        # TODO: manage one global list of commands as ordering can be important between modules
        # pfSense does not apply a VLAN description: such a change is only saved.
        if self.pfsense_vlans.vlan_changes:
            run = True
            cmd += self.pfsense_vlans.get_update_cmds()

        if self.pfsense_interfaces.result["changed"]:
            run = True
            cmd += self.pfsense_interfaces.get_update_cmds()

        if self.pfsense_dhcp_statics.result["changed"]:
            run = True
            cmd += self.pfsense_dhcp_statics.get_update_cmds()

        if self.vip_changes:
            run = True
            cmd += vip_apply_cmds(self.vip_changes)

        cmd += "if (filter_configure() == 0) { \n"
        if self.pfsense_aliases.result["changed"]:
            run = True
            cmd += "clear_subsystem_dirty('aliases');\n"

        if self.pfsense_nat_port_forwards.result["changed"] or self.pfsense_nat_outbounds.result["changed"]:
            run = True
            cmd += "clear_subsystem_dirty('natconf');\n"

        if (
            self.pfsense_rules.result["changed"]
            or self.pfsense_rule_separators.result["changed"]
            or self.pfsense_nat_port_forwards.result["changed"]
            or self.pfsense_nat_outbounds.result["changed"]
        ):
            run = True
            cmd += "clear_subsystem_dirty('filter');\n"
        cmd += "}"
        if self.vip_changes:
            cmd += " else { exit(1); }"
            # Native CARP debug output can contain credentials from the saved config.
            rc, _stdout, stderr = self.pfsense.phpshell(cmd, debug=False)
            return rc, "", stderr
        if run:
            return self.pfsense.phpshell(cmd)

        return ("", "", "")

    def _parse_floating_interfaces(self, interfaces):
        """parse interfaces"""
        res = set()
        for interface in interfaces.split(","):
            parsed = self.pfsense.parse_interface(interface, fail=False)
            if parsed is not None:
                res.add(parsed)
        return res

    def want_rule(self, rule_elt, rules, name_field="name", scoped_floating=False, purge_unnamed=False):
        """return True if we want to keep rule_elt"""
        descr = rule_elt.find("descr")
        interface = rule_elt.find("interface")
        floating = rule_elt.find("floating") is not None

        # Scoped firewall purges include unnamed rules.
        if interface is None or (descr is None and (not purge_unnamed or rule_elt.tag != "rule")):
            return True

        name = descr.text if descr is not None else None
        if name in self.module.params["ignored_rules"]:
            return True

        key = "{0}_{1}".format(interface.text, floating)
        if key not in self.defined_rules:
            defined_rules = set()
            self.defined_rules[key] = defined_rules
        else:
            defined_rules = self.defined_rules[key]
            # a rule can only exists once on an interface
            if name in defined_rules:
                return False

        for rule in rules:
            if rule["state"] == "absent":
                continue
            if rule[name_field] != name:
                continue

            rule_floating = rule.get("floating")
            if isinstance(rule_floating, str):
                rule_floating = rule_floating.lower() in ("yes", "true")
            rule_floating = bool(rule_floating)
            if floating != rule_floating:
                continue

            if floating and not scoped_floating:
                defined_rules.add(name)
                return True
            parsed = self.pfsense.parse_interface(rule["interface"], fail=False)
            if parsed is not None and parsed == interface.text:
                defined_rules.add(name)
                return True
        return False

    def want_rule_separator(self, separator_elt, rule_separators):
        """return True if we want to keep separator_elt"""
        name = separator_elt.find("text").text
        interface = separator_elt.find("if").text

        for separator in rule_separators:
            if separator["state"] == "absent":
                continue
            if separator["name"] != name:
                continue
            if separator.get("floating"):
                if interface == "floatingrules":
                    return True
            else:
                parsed = self.pfsense.parse_interface(separator["interface"], fail=False)
                if parsed is not None and parsed == interface:
                    return True
        return False

    def want_alias(self, alias_elt, aliases):
        """return True if we want to keep alias_elt"""
        name = alias_elt.find("name")
        alias_type = alias_elt.find("type")

        # probably not an alias
        if name is None or type is None:
            return True

        if name.text in self.module.params["ignored_aliases"]:
            return True

        for alias in aliases:
            if alias["state"] == "absent":
                continue
            if alias["name"] == name.text and alias["type"] == alias_type.text:
                return True
        return False

    @staticmethod
    def want_interface(interface_elt, interfaces):
        """return True if we want to keep interface_elt"""
        descr_elt = interface_elt.find("descr")
        if descr_elt is not None and descr_elt.text:
            name = descr_elt.text
        else:
            name = interface_elt.tag

        for interface in interfaces:
            if interface["state"] == "absent":
                continue
            if interface["descr"] == name:
                return True
        return False

    @staticmethod
    def want_vlan(vlan_elt, vlans):
        """return True if we want to keep vlan_elt"""
        tag = int(vlan_elt.find("tag").text)
        interface = vlan_elt.find("if")

        for vlan in vlans:
            if vlan["state"] == "absent":
                continue
            if vlan["vlan_id"] == tag and vlan["interface"] == interface.text:
                return True
        return False

    @staticmethod
    def is_filtered(interface_filter, params, allow_scoped_floating=False):
        if interface_filter is None:
            return False

        if "floating" in params:
            if isinstance(params["floating"], str):
                floating = params["floating"].lower()
            else:
                floating = "true" if params["floating"] else "false"

            if floating != "false" and floating != "no":
                if "floating" in interface_filter:
                    return False
                interface = params.get("interface")
                if interface is None:
                    return not (allow_scoped_floating and any(value.startswith("floating:") for value in interface_filter))
                return "floating:" + interface.lower() not in interface_filter

        return params["interface"].lower() not in interface_filter

    def run_rules(self):
        """process input params to add/update/delete all rules"""

        want = self.module.params["aggregated_rules"]
        interface_filter = self.module.params["interface_filter"].lower().split(" ") if self.module.params.get("interface_filter") is not None else None
        scoped_floating = (
            interface_filter is not None and "floating" not in interface_filter and any(value.startswith("floating:") for value in interface_filter)
        )

        if want is None:
            return

        want = [self.pfsense_rules.normalize_interface(params) for params in want]

        # delete every other rule if required
        if self.module.params["purge_rules"]:
            todel = []
            for rule_elt in self.pfsense_rules.root_elt:
                if not self.want_rule(rule_elt, want, scoped_floating=scoped_floating, purge_unnamed=interface_filter is not None):
                    params = {}
                    params["state"] = "absent"
                    descr = rule_elt.find("descr")
                    params["name"] = descr.text if descr is not None else None

                    if rule_elt.find("floating") is not None:
                        params["floating"] = True
                        interfaces = (rule_elt.findtext("interface") or "").split(",")
                        # Check before resolving display names so a shared rule stays shared
                        # even if one of its interfaces is unavailable.
                        if scoped_floating and len(interfaces) != 1:
                            continue
                        params["interface"] = list()
                        for interface in interfaces:
                            target = self.pfsense.get_interface_display_name(interface, return_none=True)
                            if target is not None:
                                params["interface"].append(target)
                        if not params["interface"]:
                            continue
                        params["interface"] = ",".join(params["interface"])
                    else:
                        params["interface"] = self.pfsense.get_interface_display_name(rule_elt.find("interface").text, return_none=True)

                    if params["interface"] is None:
                        continue

                    todel.append(params)

            for params in todel:
                if self.is_filtered(interface_filter, params):
                    continue
                self.pfsense_rules.run(params, match_floating_interface=scoped_floating)

        # generating order if required
        if self.module.params.get("order_rules"):
            last_rules = dict()
            for params in want:
                if params.get("before") is not None or params.get("after") is not None:
                    self.module.fail_json(msg="You can't use after or before parameters on rules when using order_rules (see {0})".format(params["name"]))

                if params.get("state") == "absent":
                    continue

                if params.get("floating"):
                    key = "floating"
                else:
                    key = params["interface"]

                # first rule on interface
                if key not in last_rules:
                    params["after"] = "top"
                    last_rules[key] = params["name"]
                    continue

                params["after"] = last_rules[key]
                last_rules[key] = params["name"]

        # processing aggregated parameters
        for params in want:
            if self.is_filtered(interface_filter, params):
                continue
            # Skip rules whose interface doesn't exist on this firewall
            if params.get("state", "present") != "absent" and params.get("interface") is not None:
                if params.get("floating"):
                    # For floating rules, filter out invalid interfaces from the list
                    valid = [i for i in params["interface"].split(",") if i == "any" or self.pfsense.parse_interface(i, fail=False) is not None]
                    if not valid:
                        continue
                    params["interface"] = ",".join(valid)
                else:
                    if self.pfsense.parse_interface(params["interface"], fail=False) is None:
                        continue
            self.pfsense_rules.run(params, match_floating_interface=scoped_floating)

    def run_nat_outbounds_rules(self):
        """process input params to add/update/delete all nat_outbound rules"""

        want = self.module.params["aggregated_nat_outbounds"]
        interface_filter = self.module.params["interface_filter"].lower().split(" ") if self.module.params.get("interface_filter") is not None else None

        if want is None:
            return

        # delete every other rule if required
        if self.module.params["purge_nat_outbounds"]:
            todel = []
            for rule_elt in self.pfsense_nat_outbounds.root_elt:
                if not self.want_rule(rule_elt, want, name_field="descr"):
                    params = {}
                    params["state"] = "absent"
                    params["descr"] = rule_elt.find("descr").text
                    params["interface"] = self.pfsense.get_interface_display_name(rule_elt.find("interface").text, return_none=True)

                    if params["interface"] is None:
                        continue

                    todel.append(params)

            for params in todel:
                if self.is_filtered(interface_filter, params):
                    continue
                self.pfsense_nat_outbounds.run(params)

        # processing aggregated parameters
        for params in want:
            if self.is_filtered(interface_filter, params):
                continue
            # Skip rules whose interface doesn't exist on this firewall
            if params.get("state", "present") != "absent" and params.get("interface") is not None:
                if self.pfsense.parse_interface(params["interface"], fail=False) is None:
                    continue
            self.pfsense_nat_outbounds.run(params)

    def run_nat_port_forwards_rules(self):
        """process input params to add/update/delete all nat_port_forwards_rule rules"""

        want = self.module.params["aggregated_nat_port_forwards"]
        interface_filter = self.module.params["interface_filter"].lower().split(" ") if self.module.params.get("interface_filter") is not None else None

        if want is None:
            return

        # delete every other rule if required
        if self.module.params["purge_nat_port_forwards"]:
            todel = []
            for rule_elt in self.pfsense_nat_port_forwards.root_elt:
                if not self.want_rule(rule_elt, want, name_field="descr"):
                    params = {}
                    params["state"] = "absent"
                    params["descr"] = rule_elt.find("descr").text
                    params["interface"] = self.pfsense.get_interface_display_name(rule_elt.find("interface").text, return_none=True)

                    if params["interface"] is None:
                        continue

                    todel.append(params)

            for params in todel:
                if self.is_filtered(interface_filter, params):
                    continue
                self.pfsense_nat_port_forwards.run(params)

        # processing aggregated parameters
        for params in want:
            if self.is_filtered(interface_filter, params):
                continue
            # Skip rules whose interface doesn't exist on this firewall
            if params.get("state", "present") != "absent" and params.get("interface") is not None:
                if self.pfsense.parse_interface(params["interface"], fail=False) is None:
                    continue
            self.pfsense_nat_port_forwards.run(params)

    def run_aliases(self):
        """process input params to add/update/delete all aliases"""
        want = self.module.params["aggregated_aliases"]

        if want is None:
            return

        # processing aggregated parameter
        for param in want:
            self.pfsense_aliases.run(param)

        # delete every other alias if required
        if self.module.params["purge_aliases"]:
            todel = []
            for alias_elt in self.pfsense_aliases.root_elt:
                if not self.want_alias(alias_elt, want):
                    params = {}
                    params["state"] = "absent"
                    params["name"] = alias_elt.find("name").text
                    todel.append(params)

            for params in todel:
                self.pfsense_aliases.run(params)

    def run_dhcp_statics(self):
        """process input params to add/update/delete all DHCP static mappings"""
        want = self.module.params["aggregated_dhcp_statics"]

        if want is None:
            return

        # processing aggregated parameter, remembering the static maps the present items resolved to.
        # Purge keeps those elements instead of matching each static map against the params, which
        # would repeat the netif resolution and the cid/mac matching of PFSenseDHCPStaticModule.
        wanted_elts = set()
        for param in want:
            self.pfsense_dhcp_statics.run(param)
            if param["state"] == "present":
                wanted_elts.add(self.pfsense_dhcp_statics.target_elt)

        # delete every other static map by element: a second cid/mac search could find a different one
        if self.module.params["purge_dhcp_statics"]:
            for dhcp_elt in self.pfsense_dhcp_statics.managed_dhcp_servers():
                for staticmap_elt in dhcp_elt.findall("staticmap"):
                    if staticmap_elt not in wanted_elts:
                        self.pfsense_dhcp_statics.remove_staticmap(dhcp_elt, staticmap_elt)

    def run_interfaces(self):
        """process input params to add/update/delete all interfaces"""
        want = self.module.params["aggregated_interfaces"]

        if want is None:
            return

        # processing aggregated parameter
        for param in want:
            self.pfsense_interfaces.run(param)

        # delete every other if required
        if self.module.params["purge_interfaces"]:
            todel = []
            for interface_elt in self.pfsense_interfaces.root_elt:
                if not self.want_interface(interface_elt, want):
                    params = {}
                    params["state"] = "absent"
                    descr_elt = interface_elt.find("descr")
                    if descr_elt is not None and descr_elt.text:
                        params["descr"] = descr_elt.text
                        todel.append(params)

            for params in todel:
                self.pfsense_interfaces.run(params)

    def run_rule_separators(self):
        """process input params to add/update/delete all separators"""
        want = self.module.params["aggregated_rule_separators"]
        interface_filter = self.module.params["interface_filter"].lower().split(" ") if self.module.params.get("interface_filter") is not None else None

        if want is None:
            return

        # processing aggregated parameter
        for params in want:
            if self.is_filtered(interface_filter, params, allow_scoped_floating=True):
                continue
            # Skip separators whose interface doesn't exist on this firewall
            if params.get("state", "present") != "absent" and params.get("interface") is not None and not params.get("floating"):
                if self.pfsense.parse_interface(params["interface"], fail=False) is None:
                    continue
            self.pfsense_rule_separators.run(params)

        # delete every other if required
        if self.module.params["purge_rule_separators"]:
            todel = []
            for interface_elt in self.pfsense_rule_separators.separators:
                for separator_elt in interface_elt:
                    if not self.want_rule_separator(separator_elt, want):
                        params = {}
                        params["state"] = "absent"
                        params["name"] = separator_elt.find("text").text
                        if interface_elt.tag == "floatingrules":
                            params["floating"] = True
                        else:
                            params["interface"] = self.pfsense.get_interface_display_name(interface_elt.tag, return_none=True)
                            if params["interface"] is None:
                                continue
                        todel.append(params)

            for params in todel:
                if self.is_filtered(interface_filter, params):
                    continue
                self.pfsense_rule_separators.run(params)

    def run_vlans(self):
        """process input params to add/update/delete all VLANs"""
        want = self.module.params["aggregated_vlans"]

        if want is None:
            return

        # processing aggregated parameter
        for param in want:
            self.pfsense_vlans.run(param)

        # delete every other if required
        if self.module.params["purge_vlans"]:
            todel = []
            for vlan_elt in self.pfsense_vlans.root_elt:
                if not self.want_vlan(vlan_elt, want):
                    params = {}
                    params["state"] = "absent"
                    params["interface"] = vlan_elt.find("if").text
                    params["vlan_id"] = int(vlan_elt.find("tag").text)
                    todel.append(params)

            for params in todel:
                self.pfsense_vlans.run(params)

    def _vip_in_scope(self, interface, selected):
        if selected is None:
            return True
        if interface and interface.startswith("_vip"):
            parent = self.pfsense.find_virtual_ip(interface[4:], fields=("uniqid",), modes=("carp",))
            interface = parent.findtext("interface") if parent is not None else None
        return interface in selected

    def _run_virtual_ip(self, vip, params):
        vip.run(params)
        self.vip_commands[vip.mode].extend(vip.result["commands"])
        if vip.apply_change is not None:
            self.vip_changes.append(vip.apply_change)

    def _saved_virtual_ips(self, mode):
        """Yield the canonical address and XML element for each valid saved VIP of this type."""
        for entry in self.pfsense.get_elements("virtualip/vip"):
            if entry.findtext("mode") == mode:
                try:
                    address = ip_address(entry.findtext("subnet"))
                except ValueError:
                    continue
                yield address, entry

    def _run_virtual_ip_entries(self, mode, entries, state, selected):
        saved = dict(self._saved_virtual_ips(mode)) if selected is not None else {}
        for address, params in entries.items():
            if params["state"] != state:
                continue
            existing = saved.get(address)
            if existing is not None and not self._vip_in_scope(existing.findtext("interface"), selected):
                continue
            if state == "absent" and selected is not None and existing is None:
                continue
            if state == "present" and selected is not None:
                interface, parent = resolve_vip_interface(self.pfsense, mode, params["interface"])
                if parent is not None:
                    interface = parent.findtext("interface")
                if interface not in selected:
                    continue
            vip = PFSenseVirtualIPModule(self.module, mode, self.pfsense)
            self._run_virtual_ip(vip, params)

    def _purge_virtual_ips(self, mode, entries, selected, requested_bindings=()):
        bindings = set(requested_bindings)
        if mode == "carp":
            bindings.update(entry.findtext("interface") for entry in self.pfsense.get_elements("virtualip/vip"))
        for address, entry in self._saved_virtual_ips(mode):
            if address in entries or not self._vip_in_scope(entry.findtext("interface"), selected):
                continue
            if mode == "carp" and "_vip" + (entry.findtext("uniqid") or "") in bindings:
                continue
            vip = PFSenseVirtualIPModule(self.module, mode, self.pfsense)
            self._run_virtual_ip(vip, {"address": str(address), "state": "absent"})

    def run_virtual_ips(self):
        params = self.module.params
        if params["aggregated_virtual_ip_aliases"] is None and params["aggregated_virtual_ip_carps"] is None:
            return
        entries = {"ipalias": {}, "carp": {}}
        for mode, option in (("ipalias", "aggregated_virtual_ip_aliases"), ("carp", "aggregated_virtual_ip_carps")):
            for entry in params[option] or []:
                try:
                    address = ip_interface(entry["address"]).ip
                except ValueError:
                    self.module.fail_json(msg="address must be an IPv4 or IPv6 address with an optional prefix length")
                if address in entries[mode]:
                    self.module.fail_json(msg=f"Duplicate {mode} virtual IP address {address}")
                entries[mode][address] = entry

        selected = None
        if params["interface_filter"] is not None:
            selected = set()
            for name in params["interface_filter"].lower().split():
                interface = "lo0" if name in ("lo0", "localhost") else self.pfsense.parse_interface(name, fail=False, with_virtual=False)
                if interface is not None:
                    selected.add(interface)

        aliases, carps = entries["ipalias"], entries["carp"]
        purge = params["purge_virtual_ips"]
        self._run_virtual_ip_entries("ipalias", aliases, "absent", selected)
        if purge:
            self._purge_virtual_ips("ipalias", aliases, selected)
        self._run_virtual_ip_entries("carp", carps, "absent", selected)
        if purge and self.pfsense.virtualip is not None:
            # Free VHIDs before updates, retaining parents needed by saved or requested aliases.
            requested_bindings = (
                resolve_vip_interface(self.pfsense, "ipalias", entry["interface"])[0] for entry in aliases.values() if entry["state"] == "present"
            )
            self._purge_virtual_ips("carp", carps, selected, requested_bindings)
        self._run_virtual_ip_entries("carp", carps, "present", selected)
        self._run_virtual_ip_entries("ipalias", aliases, "present", selected)
        if purge:
            # A requested alias may have moved to a different CARP VIP or an assigned interface.
            self._purge_virtual_ips("carp", carps, selected)

    def commit_changes(self):
        """apply changes and exit module"""
        self.pfsense_aliases.validate_removals()
        stdout = ""
        stderr = ""
        changed = (
            self.pfsense_aliases.result["changed"]
            or self.pfsense_dhcp_statics.result["changed"]
            or self.pfsense_interfaces.result["changed"]
            or self.pfsense_nat_outbounds.result["changed"]
            or self.pfsense_nat_port_forwards.result["changed"]
            or self.pfsense_rules.result["changed"]
            or self.pfsense_rule_separators.result["changed"]
            or self.pfsense_vlans.result["changed"]
            or any(self.vip_commands.values())
        )

        if changed and not self.module.check_mode:
            self.pfsense.write_config(descr="aggregated change")
            (rc, stdout, stderr) = self._update()
            if rc and (self.pfsense_vlans.result["changed"] or self.vip_changes):
                self.module.fail_json(msg="Aggregate configuration was saved, but pfSense could not apply it", changed=True, rc=rc, stderr=stderr)

        result = {}
        result["result_aliases"] = self.pfsense_aliases.result["commands"]
        result["result_dhcp_statics"] = self.pfsense_dhcp_statics.result["commands"]
        result["result_interfaces"] = self.pfsense_interfaces.result["commands"]
        result["result_nat_outbounds"] = self.pfsense_nat_outbounds.result["commands"]
        result["result_nat_port_forwards"] = self.pfsense_nat_port_forwards.result["commands"]
        result["result_rules"] = self.pfsense_rules.result["commands"]
        result["result_rule_separators"] = self.pfsense_rule_separators.result["commands"]
        result["result_vlans"] = self.pfsense_vlans.result["commands"]
        result["result_virtual_ip_aliases"] = self.vip_commands["ipalias"]
        result["result_virtual_ip_carps"] = self.vip_commands["carp"]
        result["changed"] = changed
        result["stdout"] = stdout
        result["stderr"] = stderr
        if changed and self.before is not None:
            diff = self._configuration_diff()
            if diff["after"]:
                result["diff"] = diff
        self.module.exit_json(**result)


def main():
    argument_spec = dict(
        aggregated_aliases=dict(
            type="list", elements="dict", options=ALIAS_ARGUMENT_SPEC, mutually_exclusive=ALIAS_MUTUALLY_EXCLUSIVE, required_if=ALIAS_REQUIRED_IF
        ),
        aggregated_dhcp_statics=dict(
            type="list", elements="dict", options=DHCP_STATIC_ARGUMENT_SPEC, required_if=DHCP_STATIC_REQUIRED_IF, required_one_of=DHCP_STATIC_REQUIRED_ONE_OF
        ),
        aggregated_interfaces=dict(
            type="list", elements="dict", options=INTERFACE_ARGUMENT_SPEC, required_if=INTERFACE_REQUIRED_IF, mutually_exclusive=INTERFACE_MUTUALLY_EXCLUSIVE
        ),
        aggregated_rules=dict(type="list", elements="dict", options=RULE_ARGUMENT_SPEC),
        aggregated_nat_outbounds=dict(type="list", elements="dict", options=NAT_OUTBOUND_ARGUMENT_SPEC, required_if=NAT_OUTBOUND_REQUIRED_IF),
        aggregated_nat_port_forwards=dict(type="list", elements="dict", options=NAT_PORT_FORWARD_ARGUMENT_SPEC, required_if=NAT_PORT_FORWARD_REQUIRED_IF),
        aggregated_rule_separators=dict(
            type="list",
            elements="dict",
            options=RULE_SEPARATOR_ARGUMENT_SPEC,
            required_one_of=RULE_SEPARATOR_REQUIRED_ONE_OF,
            mutually_exclusive=RULE_SEPARATOR_MUTUALLY_EXCLUSIVE,
        ),
        aggregated_vlans=dict(type="list", elements="dict", options=VLAN_ARGUMENT_SPEC),
        aggregated_virtual_ip_aliases=dict(
            type="list", elements="dict", options=dict(VIP_ARGUMENT_SPEC, **MODE_ARGUMENT_SPEC["ipalias"]), required_if=MODE_REQUIRED_IF["ipalias"]
        ),
        aggregated_virtual_ip_carps=dict(
            type="list", elements="dict", options=dict(VIP_ARGUMENT_SPEC, **MODE_ARGUMENT_SPEC["carp"]), required_if=MODE_REQUIRED_IF["carp"]
        ),
        order_rules=dict(default=False, type="bool"),
        purge_aliases=dict(default=False, type="bool"),
        purge_dhcp_statics=dict(default=False, type="bool"),
        purge_interfaces=dict(default=False, type="bool"),
        purge_nat_outbounds=dict(default=False, type="bool"),
        purge_nat_port_forwards=dict(default=False, type="bool"),
        purge_rules=dict(default=False, type="bool"),
        purge_rule_separators=dict(default=False, type="bool"),
        purge_virtual_ips=dict(default=False, type="bool"),
        purge_vlans=dict(default=False, type="bool"),
        interface_filter=dict(required=False, type="str"),
        ignored_aliases=dict(type="list", elements="str", default=[]),
        ignored_rules=dict(type="list", elements="str", default=[]),
    )

    required_one_of = [
        [
            "aggregated_aliases",
            "aggregated_dhcp_statics",
            "aggregated_interfaces",
            "aggregated_nat_outbounds",
            "aggregated_nat_port_forwards",
            "aggregated_rules",
            "aggregated_rule_separators",
            "aggregated_virtual_ip_aliases",
            "aggregated_virtual_ip_carps",
            "aggregated_vlans",
        ]
    ]

    module = AnsibleModule(argument_spec=argument_spec, required_one_of=required_one_of, supports_check_mode=True)

    pfmodule = PFSenseModuleAggregate(module)

    pfmodule.run_vlans()
    pfmodule.run_interfaces()
    pfmodule.run_dhcp_statics()
    pfmodule.run_virtual_ips()

    pfmodule.run_aliases()
    pfmodule.run_nat_outbounds_rules()
    pfmodule.run_nat_port_forwards_rules()
    pfmodule.run_rules()
    pfmodule.run_rule_separators()

    pfmodule.commit_changes()


if __name__ == "__main__":
    main()
