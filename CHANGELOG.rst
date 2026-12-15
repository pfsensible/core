=============================
pfSensible.Core Release Notes
=============================

.. contents:: Topics

v0.8.0
======

Release Summary
---------------

This is a fairly major release with a large number of changes.  The major change under the hood is a rewrite of the configuration
writing code to make it much safer.  Most significanty, it does:
* Atomic replacement using temporary files in the config directory.
* Native config locking and stale-snapshot rejection.
* Lock release before PHP apply hooks.
* XML, structural, and native PHP validation before replacement.
* Correct XML entity handling.

The other major impact came from the use of AI to fix a number of outstanding issues, expanding existing modules - particularly
IPv6 support, and writing new modules.

Looking forward, there are likely to be other major changes on the horizon.  pfSense 26.10 is promised to provide an API to make
configuration changes, while keeping the current PHP code for at least a while longer.  The pfsensible collection will use this
period to transition to using the API under the hood to make changes.

Major Changes
-------------

- Config file protections

  * Atomic replacement using temporary files in the config directory.
  * Native config locking and stale-snapshot rejection.
  * XML, structural, and native PHP validation before replacement.
  * Protected rotating ``config.xml.ansible.bak``.
  * Ownership/permission preservation and synced writes.
  * Correct XML entity handling.
  * Lock release before PHP apply hooks.

Minor Changes
-------------

- Add pfsense_nat_rule_separator to manage separators on the pfSense NAT Port Forward tab (https://github.com/pfsensible/core/issues/27).
- Add pfsense_rfc2136 to manage RFC 2136 dynamic DNS clients.
- Allow passings lists to interface parameters (https://github.com/pfsensible/core/pull/294)
- Allow virtual IP descriptions in stacked IP aliases, remote logging source selection, OpenVPN interface selection, and firewall and NAT rule addresses (https://github.com/pfsensible/core/pull/310).
- pfsense_aggregate - add ``aggregated_dhcp_statics`` and ``purge_dhcp_statics`` to manage many DHCP static mappings in a single module call, reported in ``result_dhcp_statics`` (https://github.com/pfsensible/core/pull/311).
- pfsense_aggregate - add `aggregated_virtual_ip_carps` and `aggregated_virtual_ip_aliases` to apply CARP VIPs and their stacked IP aliases in one task.
- pfsense_aggregate - add `purge_virtual_ips` and support `interface_filter` for CARP VIPs and IP aliases.
- pfsense_aggregate - support Ansible diff mode for changes to managed configuration, including in check mode.
- pfsense_aggregate - support ``floating:INTERFACE`` in ``interface_filter`` to manage floating rules assigned exclusively to that interface. Scoped selectors apply listed floating rule separators and keep unlisted floating rule separators.
- pfsense_authserver_radius - add the ``msg_auth`` option to send the Message-Authenticator attribute or not (Disable Message Authenticator in the webGUI). pfSense sends it only when ``disable_radius_msg_auth`` is absent, so ``true`` removes the element and ``false`` writes it empty. When omitted, the stored setting is kept.
- pfsense_dhcp_relay - add a module for configuring DHCPv4 and DHCPv6 relay (https://github.com/pfsensible/core/issues/72).
- pfsense_dhcp_server - add the ``dnsregpolicy``, ``earlydnsregpolicy`` and ``custom_kea_config`` options of the Kea backend, the ``ddnsdomainprimaryport``, ``ddnsdomainsecondary`` and ``ddnsdomainsecondaryport`` options, and the ``filename32arm``, ``filename64arm`` and ``uefihttpboot`` network boot options. When one is not set, the current setting is left unchanged (https://github.com/pfsensible/core/issues/278).
- pfsense_dhcp_server - add the ``netboot`` option ("Enable Network Booting"), without which pfSense does not give ``nextserver``, ``filename`` and ``rootpath`` to the DHCP clients. When not set, the current setting is left unchanged.
- pfsense_dhcp_server, pfsense_dhcp_static and pfsense_aggregate (``aggregated_dhcp_statics``) - with the Kea backend, reconfigure the DNS Resolver or Forwarder, as the web GUI does, when a change alters the leases or static mappings it registers.
- pfsense_dhcp_static - name static mappings that have no client identifier by their MAC address in ``commands``, and report ``hostname`` and ``descr`` changes (https://github.com/pfsensible/core/pull/311).
- pfsense_dhcp_static and pfsense_aggregate (``aggregated_dhcp_statics``) - add the ``earlydnsregpolicy`` and ``custom_kea_config`` options of the Kea backend. When one is not set, the current setting is left unchanged (https://github.com/pfsensible/core/issues/278).
- pfsense_dns_resolver - ``sslcert`` also takes the refid of a certificate when no certificate has this description, to choose between certificates with the same description. (https://github.com/pfsensible/core/issues/269)
- pfsense_dns_resolver - new ``dns64``, ``dns64_prefix`` and ``allow_dns64_for_localhost`` options ("DNS64 Support", "DNS64 Prefix" and "DNS64 for Localhost"). They are stored as the page of the running pfSense version stores them, as a dns64 element since configuration version 24.1 and as flat fields before. When not set, the current setting is left unchanged.
- pfsense_dns_resolver - new ``dnsrecordcache``, ``aggressivensec``, ``disable_auto_added_access_control``, ``disable_auto_added_host_entries`` and ``use_caps`` options, from the Advanced Settings page of the DNS Resolver ("Serve Expired", "Aggressive NSEC", "Disable Auto-added Access Control", "Disable Auto-added Host Entries" and "Experimental Bit 0x20 Support"). When not set, the current setting is left unchanged.
- pfsense_dns_resolver - new ``qname_minimisation``, ``qname_minimisation_strict``, ``sock_queue_timeout`` and ``infra_keep_probing`` options, from the Advanced Settings page of the DNS Resolver ("Query Name Minimization", "Strict Query Name Minimization", "Drop Old UDP Queries" and "Keep Probing"). When not set, the current setting is left unchanged.
- pfsense_dns_resolver - warn when ``disable_auto_added_access_control`` is set and the DNS Resolver has no access list, as it then answers no client but the firewall.
- pfsense_gateway - add latencylow and latencyhigh parameters (https://github.com/pfsensible/core/pull/295)
- pfsense_gateway - new ``dpinger_dont_add_static_route`` option, to not add a static route through the gateway to its monitor address.
- pfsense_gateway - new ``gw_down_kill_states`` option, State Killing on Gateway Failure for this gateway (``none``, ``down``, or an empty string for the global setting). A new gateway gets an empty string as in the GUI, also when pfsense_interface creates it (https://github.com/pfsensible/core/issues/277).
- pfsense_gateway - new ``interval``, ``loss_interval``, ``time_period``, ``alert_interval`` and ``data_payload`` options, the probe settings of the gateway monitoring. When not set, the current setting is left unchanged.
- pfsense_interface and pfsense_aggregate now accept gateway addresses when configuring static interfaces, allowing the gateway and interface to be configured in the same task.
- pfsense_interface and pfsense_aggregate now support DHCP6, 6rd, 6to4, and Track Interface IPv6 configuration modes (https://github.com/pfsensible/core/issues/123).
- pfsense_interface and pfsense_aggregate now support configuring PPPoE client credentials and assigning PPPoE links to interfaces (https://github.com/pfsensible/core/issues/261).
- pfsense_ipsec and pfsense_ipsec_aggregate - accept a gateway group name as the local interface for an IPsec Phase 1 tunnel.
- pfsense_ipsec, pfsense_ipsec_aggregate - new ``prfselect_enable`` option, the "PRF Selection" setting of a phase 1 ("Enable manual Pseudo-Random Function (PRF) selection"). It is stored as ``yes`` or removed, as the web GUI does. Without it, pfSense leaves the PRF out of the IKE proposals and the ``prf`` of pfsense_ipsec_proposal is not used. When not set, the current setting is left unchanged.
- pfsense_ipsec_p2 - support ``--diff``. The diff of a phase 2 creation or update was always empty.
- pfsense_ipsec_p2, pfsense_ipsec_aggregate - new ``keepalive`` option, the Keep Alive setting of a phase 2. When not set, the current setting is left unchanged.
- pfsense_log_settings - add the ``default_log_level`` option (Status > System Logs > Settings, Default Log Level). An empty string removes the setting, as the Default choice of the webGUI does.
- pfsense_log_settings - add the ``nologipoptions`` option (Status > System Logs > Settings, Packets blocked due to IP options). A change reloads the filter and restarts filterlog, as the webGUI does.
- pfsense_log_settings - restart filterlog only when ``nologipoptions`` changes, as the webGUI does. Any change restarted it before, which stopped the firewall log for a moment.
- pfsense_nat_port_forward - Now accepts target port ranges (https://github.com/pfsensible/core/pull/309).
- pfsense_nat_port_forward - support separate ``source_port` and ``destination_port`` parameters (https://github.com/pfsensible/core/issues/59)
- pfsense_openvpn_client, pfsense_openvpn_aggregate - Allow setting and clearing OpenVPN client credentials with ``auth_user`` and ``auth_pass`` (https://github.com/pfsensible/core/issues/131).
- pfsense_openvpn_server, pfsense_openvpn_aggregate - new ``duplicate_cn`` and ``connlimit`` options ("Duplicate Connection" and "Duplicate Connection Limit"). ``connlimit`` requires ``duplicate_cn=true``, as the web GUI only shows it then. When not set, the current settings are left unchanged.
- pfsense_openvpn_server, pfsense_openvpn_aggregate - new ``netbios_enable``, ``netbios_ntype``, ``netbios_scope``, ``wins_server1``, ``wins_server2``, ``nbdd_server1`` and ``nbdd_server2`` options. As in the web GUI, the NetBIOS options are stored only while NetBIOS is enabled. When ``netbios_enable`` is not set, the NetBIOS settings are left unchanged.
- pfsense_openvpn_server, pfsense_openvpn_aggregate - on pfSense CE 2.8.0 and Plus 24.03 or later, the obsolete ``engine`` field (Hardware Crypto), which the web GUI no longer stores, is removed when a server is updated.
- pfsense_openvpn_server, pfsense_openvpn_client - ``interface`` accepts ``vip:`` followed by the description or the address of an IP alias or CARP virtual IP, as pfsense_ipsec does, and the description of an interface, which is stored as the interface name. An instance that an earlier version stored with such a description, for example ``LAN``, moves to that interface (``lan``) on the next run, which restarts it once.
- pfsense_phpshell - a failure returns ``rc``, ``stdout`` and ``stderr``.
- pfsense_phpshell - the code can report that it changed nothing with ``$ansible_changed = false;``. The module returns it as ``changed``, ``true`` by default as before.
- pfsense_route - new ``match_network`` option, to manage the route to ``network`` when no route has the description ``descr``. This takes over a route created in the GUI, or renames a route, without adding a second route to the same network.
- pfsense_rule - add statepolicy parameter (https://github.com/pfsensible/core/pull/301)
- pfsense_rule - unspecified parameters do not result in items being reset to default values (https://github.com/pfsensible/core/pull/308).
- pfsense_rule and pfsense_aggregate - add per-source connection and state limits, connection rate limiting, and state timeouts for firewall rules (https://github.com/pfsensible/core/pull/421).
- pfsense_rule, pfsense_aggregate - allow a list of interfaces for floating rules (https://github.com/pfsensible/core/issues/180).
- pfsense_setup - add nodnsrebindcheck and nohttpreferercheck parameters (https://github.com/pfsensible/core/pull/296)
- pfsense_setup - add the ``aliasesresolveinterval`` option (System > Advanced > Firewall & NAT, Aliases Hostnames Resolve Interval).
- pfsense_setup - add the ``althostnames`` option (System > Advanced > Admin Access, Alternate Hostnames).
- pfsense_setup - add the ``consolebell`` option (System > Advanced > Notifications, Console Bell).
- pfsense_setup - add the ``enableserial``, ``serialspeed``, ``primaryconsole`` and ``disableconsolemenu`` options (System > Advanced > Admin Access, Serial Communications and Console Options). The module runs ``console_configure()`` when one of them changes, as the page does.
- pfsense_setup - add the ``gw_down_kill_states`` option (System > Advanced > Miscellaneous, State Killing on Gateway Failure).
- pfsense_setup - add the ``ipsec_mb`` option (System > Advanced > Miscellaneous, IPsec-MB Cryptographic Acceleration, pfSense Plus only).
- pfsense_setup - add the ``ipv6allow`` option (System > Advanced > Networking, Allow IPv6).
- pfsense_setup - add the ``loginautocomplete``, ``quietlogin``, ``roaming``, ``noantilockout`` and ``pagenamefirst`` options (System > Advanced > Admin Access, webConfigurator).
- pfsense_setup - add the ``maximumfrags`` option (System > Advanced > Firewall & NAT, Firewall Maximum Fragment Entries).
- pfsense_setup - add the ``maximumstates`` option (System > Advanced > Firewall & NAT, Firewall Maximum States).
- pfsense_setup - add the ``powerd_enable``, ``powerd_ac_mode``, ``powerd_battery_mode`` and ``powerd_normal_mode`` options (System > Advanced > Miscellaneous, PowerD).
- pfsense_setup - add the ``pwhash`` and ``auth_refresh_time`` options (System > User Manager > Settings). Nothing is applied when they change, as pfSense reads them when it needs them.
- pfsense_setup - add the ``reflectiontimeout`` option (System > Advanced > Firewall & NAT, Reflection Timeout).
- pfsense_setup - add the ``ssh_enable``, ``ssh_port``, ``ssh_auth`` and ``ssh_agentforwarding`` options (System > Advanced > Admin Access, Secure Shell). The module runs ``restart_SSHD()`` and reloads the filter when one of them changes, as the page does.
- pfsense_setup - add the ``sshguard_threshold``, ``sshguard_blocktime`` and ``sshguard_detection_time`` options (System > Advanced > Admin Access, Login Protection).
- pfsense_setup - add the ``statepolicy`` option (System > Advanced > Firewall & NAT, Firewall State Policy).
- pfsense_setup - add the ``webguiport`` option (System > Advanced > Admin Access, TCP port of the webConfigurator). The module restarts the webConfigurator when the port changes, as the page does.
- pfsense_setup - add the ``webguiproto``, ``max_procs``, ``disablehttpredirect``, ``disablehsts`` and ``ocsp_staple`` options (System > Advanced > Admin Access, webConfigurator). The module restarts the webConfigurator when one of them changes, as the page does.
- pfsense_setup - restart sshguard when any login protection setting changes, not only ``sshguard_whitelist``.
- pfsense_user - add the ``plain_password`` option, the password of the user in clear, as an alternative to the ``password`` bcrypt hash. The module keeps the stored hash when it already matches the password. Otherwise it hashes the password on pfSense and removes the other hashes, as System > User Manager does, with the algorithm set in System > User Manager > Settings. For the account of the High Availability sync, when the sync of the admin accounts is on, it also stores the new password for the sync, as the page does.
- pfsense_vlan and pfsense_aggregate - a change of the description of a VLAN alone is only saved. The VLAN was recreated, which stopped its traffic for a moment, while pfSense does not apply the description.
- pfsense_vlan and pfsense_aggregate - a priority that changes from empty to 0 or back is only saved, since pfSense applies both as 0.

Breaking Changes / Porting Guide
--------------------------------

- The modules for IPsec phase 2 and proposals, LDAP authentication servers, NAT port forwards, and VLANs now require pfSense CE 2.5.0 or later or pfSense Plus 21.02 or later.
- pfsense_dhcp_server, pfsense_dhcp_static and pfsense_aggregate (``aggregated_dhcp_statics``) - ``numberoptions`` is now a list of options with a ``number``, a ``type`` and a ``value``, stored as the web GUI stores them. It was a string, written as is, which pfSense could not read.
- pfsense_gateway - a gateway address or a monitor address that another gateway already uses is now refused, as in the GUI. A gateway renamed in a task was added as a second gateway on the same address. As in the GUI, a task on a gateway that already shares its address with another gateway fails until one of them is changed.
- pfsense_gateway - the latency and loss thresholds and the probe settings are now checked against each other as in the GUI (for example ``losshigh`` must be greater than ``losslow``), with the gateway's current values, else the pfSense defaults, for the options a task does not set. A task setting values that the GUI refuses, such as ``losshigh`` below the default ``losslow`` of 10, now fails.
- pfsense_interface and pfsense_aggregate - ``mtu`` and ``mss`` are checked against the ranges of the web GUI. ``mtu`` must be between 576 and 9000, or between 1280 and 8192 on a GIF tunnel, and ``mss`` between 576 and 65535. Any value above 0 was accepted.
- pfsense_ipsec and pfsense_ipsec_aggregate - now require pfSense CE 2.5.2 or later or pfSense Plus 21.05 or later. The legacy disable_rekey, margintime, and responderonly options have been removed.
- pfsense_openvpn_server, pfsense_openvpn_client - ``interface`` is checked as the web GUI checks it. A value that is not an interface, a gateway group, ``any``, ``lo0`` or an IP alias or CARP virtual IP, for example a typo, a proxy ARP virtual IP or the description of a renamed virtual IP, now fails instead of being stored as the interface.
- pfsense_openvpn_server, pfsense_openvpn_client - disabling an instance whose interface (ovpnsN or ovpncN) is assigned now fails, as in the web GUI.
- pfsense_phpshell - ``stdout`` only holds what the code printed, without the shell's echo of each line of the code.
- pfsense_route - a route to a network that another route already has, directly or through an alias, is now refused as in the GUI, unless the route is disabled. It was added as a second route to the network. As in the GUI, a route that already shares its network with another route can still be saved.
- pfsensible.core now requires ansible-core 2.14 or later.

Security Fixes
--------------

- Modules no longer write ``/tmp/pfsense.debug`` on every run. This trace of the configuration changes holds the values written, secrets included (pre-shared keys, password hashes), and was readable by all. It is now only written when Ansible's debug mode is on (``ANSIBLE_DEBUG``), to a new file readable by its owner only, and a trace left by an earlier version is removed by the next module run.

Bugfixes
--------

- Modules that look up an element by description, for example ``pfsense_dns_resolver`` with ``sslcert``, now fail with a message that shows the search when several elements match, instead of crashing with ``'PFSenseModule' object has no attribute 'obj'``. (https://github.com/pfsensible/core/issues/269)
- Preserve whitespace in multiline OpenVPN custom options when native XML formatting would change it.
- Report the differing field path and reason when native validation fails and the XML comparison cannot locate the difference.
- pfsense - the modules no longer write config.xml while the Netgate Nexus controller serves the configuration (pfSense Plus 26.07 and later): pfSense then reads its configuration from the controller, and a write behind it can leave the firewall running on a configuration that matches neither. The task fails before writing and asks to stop the controller.
- pfsense_alias - Fix initialization of urltable aliases (https://github.com/pfsensible/core/pull/292)
- pfsense_alias - explicitly refresh existing PF address tables after downloading URL table changes, including when pfSense skips reloading unchanged filter rules.
- pfsense_alias and pfsense_aggregate reject deletion of aliases that are still referenced in the resulting configuration (https://github.com/pfsensible/core/issues/255).
- pfsense_authserver_radius - ``commands`` listed no field. It now lists the fields that are set or changed, with a placeholder instead of the secret.
- pfsense_authserver_radius - the diff showed the stored shared secret, which Ansible does not hide when the task gives another secret. The diff now shows a placeholder instead of the secret, and a different one for the previous secret when it changes.
- pfsense_ca - check generation options against the target pfSense installation and reject intermediate CA creation before saving an incomplete entry.
- pfsense_ca - the diff showed the private key of the CA, base64 encoded as config.xml holds it. It now shows a placeholder instead of the key, and a different one for the previous key when it changes.
- pfsense_ca - validate imported certificates and keys before saving, and pass the stored key and serial to pfSense when applying an import.
- pfsense_cert - an import put the certificate and the private key in the PHP script run by ``pfSsh.php``, which echoes the script in the module output (``stdout``), one line at a time, where Ansible could not hide the key. The script now reads them from the configuration, as ``pfsense_ca`` does.
- pfsense_cert - the diff showed the private key of the certificate, base64 encoded as config.xml holds it. Ansible hides a ``no_log`` value only as the task gives it, so it did not hide a key given in PEM form, the key that an update replaced, or the key of a deleted certificate. The diff now shows a placeholder instead of the key, and a different one for the previous key when it changes. A key that is not recognized is no longer shown in the error message.
- pfsense_cert, pfsense_ca - a key given in PEM form is no longer returned base64 encoded in the module arguments (``invocation``), where Ansible could not hide it.
- pfsense_dhcp_server - the ``dhcpinlocaltime`` option wrote a field that pfSense does not read. It is now named ``dhcpleaseinlocaltime``, with ``dhcpinlocaltime`` as an alias, and is set on every DHCP server or removed from all of them, as the web GUI does. The field written by older versions is removed.
- pfsense_dhcp_server - the diff showed the stored dynamic DNS keys of the server, of its pools and of its static mappings, and the OMAPI key, which Ansible does not hide. The diff now shows a placeholder instead of each key, and a different one for the previous dynamic DNS key of the server when it changes.
- pfsense_dhcp_server stores mac_allow and mac_deny as comma-separated values and replaces repeated XML elements written by older versions so the settings converge on subsequent runs (https://github.com/pfsensible/core/issues/262).
- pfsense_dhcp_server, pfsense_dhcp_static and pfsense_aggregate (``aggregated_dhcp_statics``) - when an existing server or mapping stores ``ddnsclientupdates`` or ``ddnsdomainkeyalgorithm`` empty or not at all, as the web GUI saves them with the Kea backend, ``allow`` and ``hmac-md5`` now leave the field as it is, since pfSense reads it as these values. Declaring such an entry as it is reported a change and wrote the values (https://github.com/pfsensible/core/issues/273).
- pfsense_dhcp_static stores MAC addresses in lowercase and matches existing mappings case-insensitively to prevent duplicate reservations (https://github.com/pfsensible/core/issues/244).
- pfsense_dns_resolver - the commands show the values of ``port``, ``tlsport`` and ``sslcertref``. They showed ``True``, and nothing when a value changed to another one. (https://github.com/pfsensible/core/issues/269)
- pfsense_dns_resolver - when several certificates have the ``sslcert`` description, the error names the description and asks for the refid of the certificate. (https://github.com/pfsensible/core/issues/269)
- pfsense_dns_resolver fixes ``state: absent`` failing because ElementTree cannot remove the ``unbound`` root element. The resolver is disabled by removing its ``enable`` flag instead. (https://github.com/pfsensible/core/issues/257)
- pfsense_dns_resolver preserves omitted settings in existing resolver configurations, including custom options managed by pfBlockerNG. (https://github.com/pfsensible/core/issues/263)
- pfsense_gateway - an update logs ``disabled``, ``monitor_disable``, ``action_disable``, ``force_down`` and ``nonlocalgateway`` from the ticked boxes. A box that stayed ticked was logged as ``=False``, and a box the task ticked was not logged.
- pfsense_gateway - an update no longer logs ``latencylow``, ``latencyhigh``, ``losslow`` or ``losshigh`` as removed (``=none``) when the task does not set them. They are left unchanged, as before.
- pfsense_gateway - validate gateway addresses against the live address and prefix on dynamically addressed interfaces such as SLAAC and DHCP (https://github.com/pfsensible/core/issues/271).
- pfsense_gateway can now create the first gateway when the configuration lacks a gateways section.
- pfsense_gateway_group - a gateway group used as the default gateway, by a static route or in another gateway group is no longer deleted. The task fails and names what uses the group. The GUI also refuses to delete the default gateway group.
- pfsense_gateway_group - apply the changes (routing, filter, gateway monitoring, dynamic DNS) as ``pfsense_gateway`` does. They were only written to the configuration, and took effect at the next reload done by something else.
- pfsense_group - a group created with a given gid, or given a new gid, left the next available gid unchanged. When the gid was equal to or above it, System > Group Manager later gave the same gid to a group it created, and saving that group renamed the system group of the first one. The next available gid now moves to the given gid plus one when needed, as it does when pfSense creates a group. It is never lowered.
- pfsense_interface - ``mss`` without ``mtu`` no longer makes the module fail with a ``TypeError``. The ``mss`` check tested ``mtu``.
- pfsense_interface - on pfSense Plus with the Netgate Nexus controller enabled, pfSense serves its configuration from the controller and leaves ``$config`` unset. The module then found no VLAN, LAGG, bridge, GIF, GRE, QinQ, PPP or OpenVPN port, and failed with "can't be assigned" for an interface on one of them. The ports are now read with ``config_get_path()`` when pfSense has it.
- pfsense_interface and pfsense_aggregate - ``mac`` accepts a lower case address and is stored in lower case with colons, as the web GUI does. pfSense did not apply an address with dashes, and set an upper case address again each time it configured the interface, which takes the link down and up. An address that an earlier version stored in upper case or with dashes is rewritten on the next run, which reconfigures the interface once.
- pfsense_interface_group - reject group names that match a configured interface identifier or description, ignoring case.
- pfsense_ipsec - the diff showed the stored PIN of a PKCS#11 token. It now shows a placeholder instead.
- pfsense_ipsec - the diff showed the stored pre-shared key of the phase 1, which Ansible does not hide when the task gives another key or uses certificates. The diff now shows a placeholder instead of the key, and a different one for the previous key when it changes.
- pfsense_ipsec, pfsense_ipsec_aggregate - fail when a ``vip:<value>`` interface matches no virtual IP. When there was no other phase 1, the tunnel was saved with an empty interface.
- pfsense_ipsec_p2 now accepts IPv6 addresses as remote VTI endpoints.
- pfsense_ipsec_p2, pfsense_ipsec_aggregate - a phase 2 update no longer reports an unchanged interface in ``local``, ``nat`` or ``remote`` in its commands when the interface is given by its name, or by its description in another case. A changed interface is now shown by its description.
- pfsense_log_settings checks the other parameters when sourceip is empty. An empty sourceip skipped the checks of nentries, logfilesize, rotatecount, logall and the remote servers. It is now stored empty, as the Default (any) choice of the webGUI does, and shown in commands.
- pfsense_log_settings stores logconfigchanges as enabled or disabled, as the webGUI does. It added an empty element for true, which left a disabled value in place, and removed the element for false, which pfSense reads as enabled.
- pfsense_nat_outbound - accept IPv6 networks and addresses in source, destination, and address instead of failing to parse them (https://github.com/pfsensible/core/issues/268).
- pfsense_nat_outbound no longer fails when logging updates to rules that already contain IPv6 addresses (https://github.com/pfsensible/core/issues/267).
- pfsense_nat_outbound now accepts bracketed IPv6 addresses and networks with a port in source, destination, and translation fields.
- pfsense_nat_outbound now updates existing IPv6 translation targets and rejects IPv6 matches on IPv4-only rules.
- pfsense_nat_port_forward - update associated filter rule when updating a NAT port forward rule (https://github.com/pfsensible/core/issues/287).
- pfsense_nat_port_forward accepts interface addresses as redirect targets and uses the interface address in the associated firewall rule (https://github.com/pfsensible/core/issues/266).
- pfsense_nat_port_forward now accepts IPv6 redirect targets, including bracketed targets with ports, and creates the corresponding associated firewall rules.
- pfsense_openvpn_client - ``disable=false`` now enables a disabled client. The ``disable`` element was left in place.
- pfsense_openvpn_client - deleting a client called ``openvpn_delete()`` with one argument instead of two.
- pfsense_openvpn_client, pfsense_openvpn_aggregate - deleting an OpenVPN client now requires only its ``name`` and ``state: absent``. The server address and mode-specific credentials are required only for ``state: present``.
- pfsense_openvpn_client, pfsense_openvpn_server, and pfsense_openvpn_override now validate the IPv6 tunnel network, and overrides validate IPv6 local and remote networks.
- pfsense_openvpn_override - deleting an override no longer resyncs the override that followed it.
- pfsense_openvpn_server - the local port check skips the disabled instances, as pfSense does, so that a disabled instance no longer keeps another one from using its port.
- pfsense_openvpn_server, pfsense_openvpn_client - ``disable`` is stored as an empty element, as the web GUI does, and an instance that is disabled already, by the web GUI or by an earlier version, is no longer rewritten.
- pfsense_openvpn_server, pfsense_openvpn_client - ``tls`` is now a ``no_log`` option, and the diff hides the stored ``tls`` and ``shared_key`` keys. Ansible could not hide them there, since config.xml holds them base64 encoded, and the diff also held a key that a change replaced. A key that is not recognized is no longer shown in the error message. A generated key is still returned, and its documentation now says to set ``no_log`` on the task.
- pfsense_openvpn_server, pfsense_openvpn_client - a ``tls`` or ``shared_key`` key given as text is no longer returned base64 encoded in the module arguments (``invocation``), where Ansible could not hide it.
- pfsense_openvpn_server, pfsense_openvpn_client - store an instance bound to a virtual IP as the web GUI does: ``interface`` set to ``_vip<uniqid>`` and, apart, ``ipaddr`` set to the VIP's address, which ``openvpn.inc`` binds to. An instance created on ``_vip<uniqid>`` by an earlier version gets its ``ipaddr`` on the next run, which restarts it once. Moving an instance off a virtual IP now clears ``ipaddr``.
- pfsense_openvpn_server, pfsense_openvpn_client, pfsense_openvpn_override - deleting an entry no longer stops the OpenVPN instance or removes its files in check mode. The PHP now runs once config.xml is written.
- pfsense_phpshell now skips PHP execution in check mode and documents how to use changed_when for read-only scripts (https://github.com/pfsensible/core/issues/264).
- pfsense_route - a route without description in the configuration no longer makes the module fail with ``'NoneType' object has no attribute 'text'``.
- pfsense_route now removes IPv6 routes from the routing table and rejects IPv6 destinations using IPv4 gateways.
- pfsense_rule - Adjust separators on the Floating tab when adding, moving, or deleting floating rules.
- pfsense_rule and pfsense_nat_port_forward now accept negated literal IPv6 matches and validate CIDR matches against the selected address family.
- pfsense_setup - an empty ``sshguard_whitelist`` no longer adds an empty pass list to a firewall that has none, which reported a change and restarted sshguard there. As the web GUI does, it clears a stored list to an empty field.
- pfsense_setup - check retained DNS gateways when DNS server addresses change.
- pfsense_setup - do not reload the filter when only ``consolebell``, ``session_timeout``, ``authmode`` or ``shellauth`` changes, as their pages do not. Run ``set_pam_auth()`` when ``authmode`` or ``shellauth`` changes, not each time ``shellauth`` is given, and ``load_crypto()`` or ``load_thermal_hardware()`` only when their setting changes.
- pfsense_setup - list the ``sshguard_whitelist`` changes in ``commands``, which showed only ``update setup general set`` for them.
- pfsense_setup - omitting dns_gateways preserves existing dns gateways.
- pfsense_setup - run the General Setup apply steps (hostname, hosts file, resolv.conf, DNS Resolver or Forwarder restart, time zone and NTP) only when a System > General Setup option changes. A change of a System > Advanced or System > User Manager > Settings option alone now runs only what its page runs on save.
- pfsense_setup - the diff held the whole ``system`` section, including the users with their password hashes, the authentication servers with their secrets and the AutoConfigBackup settings. It now holds only the fields the module manages.
- pfsense_setup - validate DNS gateways against the same directly connected subnet list as pfSense, including live interface networks, eligible virtual IP subnets, and enabled static routes.
- pfsense_setup - validate cryptographic accelerator names against the target pfSense module list when available, including the BSD Crypto Device option.
- pfsense_setup accepts false for WebGUI options and removes their configuration flags when present (https://github.com/pfsensible/core/issues/256).
- pfsense_setup accepts login colors with an optional trailing semicolon and preserves equivalent saved colors (https://github.com/pfsensible/core/issues/272).
- pfsense_user - a user created with a given uid, or given a new uid, left the next available uid unchanged. When the uid was equal to or above it, System > User Manager later gave the same uid to a user it created, and that user shared the groups and privileges of the first one. The next available uid now moves to the given uid plus one when needed, as it does when pfSense creates a user. It is never lowered.
- pfsense_user - the diff showed the IPsec pre-shared key of the user in clear. It now shows a placeholder instead.
- pfsense_user - the diff showed the stored password hash of the user, which Ansible does not hide when the task gives another password or none. The diff now shows a placeholder instead of each hash, and a different one for the previous hash when it changes.
- pfsense_vlan and pfsense_aggregate - apply VLAN changes using the same interface operations as the pfSense web UI, preserve existing VLAN names and tag types on updates, and report failures to apply changes.
- phpshell - the PHP code run by the modules declares ``global $config;`` again when debug is on, which is the default. Since 0.7.0 it was only declared with ``debug=False``.

New Modules
-----------

- pfsensible.core.pfsense_alias_info - List pfSense aliases, their contents, and usage status
- pfsensible.core.pfsense_autoconfigbackup - Manage pfSense AutoConfigBackup settings
- pfsensible.core.pfsense_cert_info - List pfSense certificate authorities, certificates and revocation lists
- pfsensible.core.pfsense_config_info - Return parts of the pfSense configuration, without its secrets
- pfsensible.core.pfsense_cron - Manage pfSense cron entries
- pfsensible.core.pfsense_dashboard - Manage pfSense dashboard configuration
- pfsensible.core.pfsense_dhcp_ha - Manage the high availability of the Kea DHCP server
- pfsensible.core.pfsense_dhcp_relay - Manage DHCP relay settings
- pfsensible.core.pfsense_dhcp_settings - Manage the general settings of the Kea DHCP server
- pfsensible.core.pfsense_dhcpv6_server - Manage pfSense DHCPv6 servers
- pfsensible.core.pfsense_hasync - Manage the high availability sync settings
- pfsensible.core.pfsense_ipsec_settings - Manage the IPsec advanced settings
- pfsensible.core.pfsense_lagg - Manage pfSense LAGG interfaces
- pfsensible.core.pfsense_log_file_settings - Manage the settings of a single log
- pfsensible.core.pfsense_nat_1to1 - Manage pfSense NAT 1:1 rules
- pfsensible.core.pfsense_nat_rule_separator - Manage pfSense NAT port forward rule separators
- pfsensible.core.pfsense_notification_certexpire - Manage pfSense certificate expiration notification settings
- pfsensible.core.pfsense_notification_slack - Manage pfSense Slack notification configuration
- pfsensible.core.pfsense_notification_smtp - Manage pfSense SMTP notification configuration
- pfsensible.core.pfsense_openvpn_aggregate - Manage multiple pfSense OpenVPN servers, clients and client specific overrides
- pfsensible.core.pfsense_rfc2136 - Manage pfSense RFC 2136 dynamic DNS updates
- pfsensible.core.pfsense_servicewatchdog - Manage pfSense Service Watchdog entries
- pfsensible.core.pfsense_snmp - Manage the SNMP daemon settings
- pfsensible.core.pfsense_softflowd - Manage pfSense softflowd configuration
- pfsensible.core.pfsense_system_patch - Manage custom pfSense system patches
- pfsensible.core.pfsense_telegraf - Manage pfSense Telegraf configuration
- pfsensible.core.pfsense_update_settings - Manage pfSense update settings
- pfsensible.core.pfsense_virtual_ip_alias - Manage an IP Alias virtual IP on pfSense
- pfsensible.core.pfsense_virtual_ip_carp - Manage a CARP virtual IP on pfSense
- pfsensible.core.pfsense_virtual_ip_other - Manage an Other virtual IP on pfSense
- pfsensible.core.pfsense_virtual_ip_proxy_arp - Manage a Proxy ARP virtual IP on pfSense

v0.7.2
======

Minor Changes
-------------

- Add note to README about using pfsense_write_config to trigger XMLRPC configuration syncs (https://github.com/pfsensible/core/issues/239).
- Remove class level imports in PFSenseModule to support the use of Mitogen (https://github.com/pfsensible/core/pull/248).
- improve pfsense.is_ce_version to better support CE and Plus comparison
- pfsense_dns_resolver -  Add ability to set Strict Outgoing Network Interface Binding (https://github.com/pfsensible/core/pull/254).
- pfsense_dns_resolver - Add preserve option to allow keeping current host definitions (https://github.com/pfsensible/core/issues/153)
- pfsense_gateway - Add losshigh/losslow parameters (https://github.com/pfsensible/core/pull/242).
- pfsense_interface - support ``--diff`` (https://github.com/pfsensible/core/pull/228).
- pfsense_openvpn_client - Return the vpnid (https://github.com/pfsensible/core/pull/243).
- pfsense_openvpn_server - Drop `ncp_enable` parameter no longer used (https://github.com/pfsensible/core/pull/238).
- pfsense_openvpn_server - No longer remove `strictusercn` option if not specified to match web interface (https://github.com/pfsensible/core/pull/238).
- pfsense_openvpn_server - add ``dco`` parameter (https://github.com/pfsensible/core/pull/224).
- pfsense_openvpn_server - add call to ``alias_make_table()`` to allow alias expansion (https://github.com/pfsensible/core/pull/223).
- pfsense_setup - add ``webguicert`` parameter (https://github.com/pfsensible/core/pull/217).
- pfsense_setup - add crypto_hardware and thermal_hardware parameters (https://github.com/pfsensible/core/pull/251).
- pfsense_setup - added sshguard_whitelist option (https://github.com/pfsensible/core/issues/129).

Bugfixes
--------

- Fix initialization of arg_route (https://github.com/pfsensible/core/pull/245).
- pfsense_ca / pfsense_cert - Fix setting of caref (https://github.com/pfsensible/core/pull/258)
- pfsense_dns_resolver - Allow IPv6 addresses for hosts and domainoverrides (https://github.com/pfsensible/core/pull/245).
- pfsense_dns_resolver - fix host aliases being misassigned when host list is reordered (https://github.com/pfsensible/core/pull/237).
- pfsense_ipsec_p2 - Fix pinghost not being set (https://github.com/pfsensible/core/issues/259).
- pfsense_openvpn_client - Fix index calculation so that it actually updates the running client configuration (https://github.com/pfsensible/core/pull/243).
- pfsense_openvpn_server - Normalize `tls` text to CRLF line endings to match web interface (https://github.com/pfsensible/core/issues/163).
- pfsense_rewrite_config - Drop obsolete and unneeded call to parse_config() (https://github.com/pfsensible/core/issues/239).
- pfsense_rule - Allow IPv6 addresses in source and destination (https://github.com/pfsensible/core/issues/219).
- pfsense_rule - Allow protocol ``any`` with destination/source ports, matching pfSense UI behaviour.
- pfsense_rule - New pass/match rules without explicit ``after`` or ``before`` are now inserted before the first block/reject rule on the same interface, preserving correct allow-before-deny ordering.
- pfsense_rule - Prevent duplicate tracker IDs from being generated or added (https://github.com/pfsensible/core/issues/222).

New Modules
-----------

- pfsensible.core.pfsense_gateway_group - Manage pfSense gateway groups

v0.7.1
======

Minor Changes
-------------

- pfsense_ipsec_p2/proposal - Add missing new DH Groups 31, 32 support in ipsec vpn (https://github.com/pfsensible/core/issues/183)
- pfsense_log_settings - add nologlinklocal4, nologsnort2c, and logconfigchanges parameters (https://github.com/pfsensible/core/pull/199).
- pfsense_user - add disabled parameter (https://github.com/pfsensible/core/pull/208).

Bugfixes
--------

- pfsense_aggregate - fix argument_spec handling for aggregated modules that broke aggregated_nat_outbounds (https://github.com/pfsensible/core/issues/201).
- pfsense_authserver_ldap - Call set_pam_auth() if needed to update system config.
- pfsense_authserver_ldap - Fix disabling ldap_allow_unauthenticated (https://github.com/pfsensible/core/issues/139).
- pfsense_ca - Better validation for name, lifetime, and dn_* parameters (https://github.com/pfsensible/core/pull/142).
- pfsense_dhcp_server - Describe denyunknown options and allow disabling it via `disabled` (https://github.com/pfsensible/core/issues/203).
- pfsense_dns_resolver - Add ability to specify Virtual IPs for interfaces (https://github.com/pfsensible/core/issues/136).
- pfsense_dns_resolver - Fix configuration without domainoverrides set (https://github.com/pfsensible/core/issues/206).
- pfsense_dns_resolver - Fix forward_tls_upstream handling in domainoverrides (https://github.com/pfsensible/core/issues/209).
- pfsense_ipsec_p2 - Allow disabling hash algorithms (https://github.com/pfsensible/core/issues/172)
- pfsense_setup - Fix PHP command to update system broken in 0.7.0 (https://github.com/pfsensible/core/pull/210).

v0.7.0
======

Release Summary
---------------

This is a major refactoring of the ``pfsensible.core`` collection.  The goal
was to support easier creation of new modules via the ``pfsensible-generate-module``
script. PFSenseModuleBase was expanded to handle more common functions via
configuration options and callback functions.

Minor Changes
-------------

- pfsense_alias - Add `url` parameter and deprecate using `address` for `urltable` and `urltable_ports` types.
- pfsense_ca - Add ability to create internal CAs. (https://github.com/pfsensible/core/issues/135)
- pfsense_rule - Change `after` to insert after the last match instead of the first.

Breaking Changes / Porting Guide
--------------------------------

- This release is only expected to work with pfSense 2.8.0+ / pfSense Plus 24.11+ due to changes in various lookup_*() functions in pfSense.

Bugfixes
--------

- Use config_get_path() to load configuration in php update commands. Fixes various update commands not working with pfSense 2.8.0 (https://github.com/pfsensible/core/issues/190)
- pfsense_ca / pfsense_cert - Fix validation of base64 encoded keys and certs. (https://github.com/pfsensible/core/issues/174)
- pfsense_ca/pfsense_cert - Restart services affected by updated certificates. (https://github.com/pfsensible/core/issues/191)
- pfsense_cert - Write generated internal certificate into config. (https://github.com/pfsensible/core/issues/186)
- pfsense_dns_resolver - do not always add an empty domainoverrides item. (https://github.com/pfsensible/core/issues/187)
- pfsense_interface - fixes removal of an interface when interface group is empty. (https://github.com/pfsensible/core/issues/182)
- pfsense_interface - fixes removal of an interface with `state: absent`. _remove_all_separators() works when no separator exists for that interface. (https://github.com/pfsensible/core/issues/170)

New Modules
-----------

- pfsensible.core.pfsense_dhcp_server - Manage pfSense DHCP servers
- pfsensible.core.pfsense_phpshell - PHP Shell
- pfsensible.core.pfsense_shellcmd - Manage pfSense shellcmds

v0.6.2
======

Minor Changes
-------------

- added ``auto`` choice for ``myid_type`` and ``peerid_type`` (https://github.com/pfsensible/core/issues/145)
- pfsense_ca - added ``key`` parameter to import CA private key (https://github.com/pfsensible/core/issues/57)
- pfsense_dns_resolver - validate ``domainoverrides.ip`` field
- pfsense_openvpn_client - added ``v4only`` and `v6only`` values for ``create_gw`` (https://github.com/pfsensible/core/issues/133)
- pfsense_openvpn_override - support changed semantics of ``push_reset`` in pfSense Plus 24.11
- pfsense_openvpn_server - no longer sort authmode items
- pfsense_setup - Update language list for pfSense 2.7.1 / pfSense Plus 23.09.
- pfsensible_interface - implemented ``ipv6_type: slaac`` and added the ``slaacusev4iface`` parameter (https://github.com/pfsensible/core/issues/121).
- pfsensible_openvpn_server - Allow ``Local Database`` for ``authmode`` parameter (https://github.com/pfsensible/core/issues/125).

Bugfixes
--------

- made pfsense_dns_resolver hosts idempotent (https://github.com/pfsensible/core/issues/151)
- pfsense - handle "."s prefixing php() output triggered by the presense of /var/run/booting and issue a warning (https://github.com/pfsensible/core/issues/118)
- pfsense_dns_resolver - allow for comma separated list of IP addresses in ``hosts.ip`` (https://github.com/pfsensible/core/discussions/150)
- pfsense_openvpn_client - add ``tls_type`` parameter
- pfsense_openvpn_client/server - apply ``tls`` setting to config (https://github.com/pfsensible/core/issues/132)
- pfsense_user - fixed setting multiple groups for a user (https://github.com/pfsensible/core/issues/130)
- set `global $config;` in phpshell() to find update commands in pfSense Plus 24.11

v0.6.1
======

Minor Changes
-------------

- Bump required ansible version to 2.12.
- Have _get_ansible_param_bool set the value to value_false if the parameter is present and false.
- Refactor pfsense_authserver_ldap and pfsense_authserver_radius.  Should not have any visible impact.
- Ship tests so other pfsensible collections can use them.
- pfsense_ca - allow for disabling `randomserial` and `trust` parameters.
- pfsense_dhcp_static - Add arp_table_static_entry argument (https://github.com/https://github.com/pfsensible/core/issues/109).

Deprecated Features
-------------------

- The pfsensible_haproxy* modules have moved to the `pfsensible.haproxy` collection and will be removed from `pfsensible.core` in version 0.8.0.

v0.6.0
======

Major Changes
-------------

- pfsense_default_gateway - Add module for setting the default gateways
- pfsense_dns_resolver - Add module for DNS resolver (unbound) settings

Minor Changes
-------------

- ipaddress support for pfSense 2.4.4
- pfsense_cert - Support EC certs (https://github.com/pfsensible/core/pull/98)
- pfsense_interface - Always return `ifname` - even on interface creation
- pfsense_interface - Prevent removal if interface is part of an interface group
- pfsense_nat_outbound - Allow for NET:INTERFACE addresses
- pfsense_nat_port_forward - 2.4.5 compatibility
- pfsense_openvpn_server - Do not allow removal of an instance with an interface assignment
- pfsense_rule - Add option to ignore an inexistent queue
- pfsense_rule - Add support for floating 'any' interface rule (https://github.com/pfsensible/core/pull/90)
- plugins/lookup/pfsense - Optimization and ignore queue setting
- tests/plays - Add plays for testing with a live pfSense instance

Bugfixes
--------

- pfsense_aggregate - Fix where a rule with a duplicated name would not be deleted if required
- pfsense_dhcp_static - Allow removing entry with just name (https://github.com/pfsensible/core/issues/69)
- pfsense_dhcp_static - Allow use of display name for netif. Error in case a interface group name is specified (https://github.com/pfsensible/core/issues/79)
- pfsense_interface - Properly shut dwon interface and kill dhclient process when removing interface (https://github.com/pfsensible/core/pull/67)
- pfsense_interface_group - Check that members list is unique
- pfsense_interface_group - Fix creation (https://github.com/pfsensible/core/issues/74)
- pfsense_interface_group - `members` is only required for creation
- pfsense_nat_outbound - Fix boolean values, invert (https://github.com/pfsensible/core/issues/92)
- pfsense_openvpn_client - Fix strictuserdn -> strictusercn option (https://github.com/pfsensible/core/pull/93)
- pfsense_openvpn_client/override/server - Allow network alias and non-strict network address for `tunnel_network`/`tunnel_network6` (https://github.com/pfsensible/core/issues/77)
- pfsense_openvpn_server - Fix use of `generate` with `shared_key` and `tls` (https://github.com/pfsensible/core/issues/81)
- pfsense_setup - No default values - leads to unexpected changes (https://github.com/pfsensible/core/issues/91)
- pfsense_user - Fix setting system group membership (https://github.com/pfsensible/core/issues/70)

New Modules
-----------

- pfsensible.core.pfsense_default_gateway - Manage pfSense default gateway
- pfsensible.core.pfsense_dns_resolver - Manage pfSense DNS resolver (unbound) settings
