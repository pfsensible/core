#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2019-2021, Orion Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: pfsense_openvpn_client
short_description: Manage pfSense OpenVPN configuration
description:
  - Manage pfSense OpenVPN configuration
version_added: 0.5.0
author: Orion Poplawski (@opoplawski)
notes:
  - For clients, C(strictusercn), C(client2client), C(gwredir), C(gwredir6) and C(push_register_dns) are stored for compatibility.
    pfSense uses these options on the server side.
options:
  name:
    description: The name of the OpenVPN configuration.
    required: true
    type: str
  mode:
    description: The client mode.
    required: false
    default: p2p_tls
    choices: [ "p2p_tls", "p2p_shared_key" ]
    type: str
  authmode:
    description: Authentication clients.  Required if mode == client_tls_user.
    default: []
    type: list
    elements: str
  auth_user:
    description:
      - Username sent to the OpenVPN server in O(mode=p2p_tls).
      - Omit to preserve the existing username. Use an empty string to clear it.
    type: str
    version_added: 0.8.0
  auth_pass:
    description:
      - Password sent to the OpenVPN server in O(mode=p2p_tls). pfSense stores it as plain text.
      - Omit to preserve the existing password. Use an empty string to clear it.
    type: str
    version_added: 0.8.0
  state:
    description: State in which to leave the OpenVPN config.
    default: present
    choices: [ "present", "absent" ]
    type: str
  disable:
    description:
      - Is the OpenVPN config disabled.
      - A client whose interface (ovpncN) is assigned cannot be disabled, as in the web GUI.
    default: false
    type: bool
  interface:
    description:
      - The local interface used by the OpenVPN client, by name or description, a gateway group, C(any) or C(lo0).
      - An IP alias or CARP virtual IP is given as C(vip:) followed by its description or its address. Its description alone, or
        C(_vip<uniqid>), is also accepted.
      - Any other value fails, as in the web GUI.
    required: false
    default: wan
    type: str
  server_addr:
    description: The address for OpenVPN to connect to. Required when I(state=present).
    type: str
  server_port:
    description: The port for OpenVPN to connect to.
    required: false
    default: 1194
    type: int
  protocol:
    description: The protocol.
    default: UDP4
    choices: [ 'UDP4', 'TCP4' ]
    type: str
  dev_mode:
    description: Device mode.
    default: tun
    choices: [ 'tun', 'tap' ]
    type: str
  tls:
    description: TLS Key.  If set to 'generate' it will create a key if one does not already exist.  Not valid with p2p_shared_key mode.
    type: str
  tls_type:
    description: Use TLS for authentication ('auth') or encyprtion and authentication ('crypt').  Only used when tls is set.
    default: 'auth'
    required: false
    choices: ["auth", "crypt"]
    type: str
    version_added: 0.6.2
  ca:
    description: Certificate Authority name. Required when I(state=present) and I(mode=p2p_tls).
    type: str
  crl:
    description: Certificate Revocation List name.
    type: str
  cert:
    description: Client certificate name.
    type: str
  cert_depth:
    description: Depth of certificates to check.
    required: false
    default: 1
    type: int
  strictusercn:
    description: Enforce a match between the common name of the client certificate and the username given at login.
    default: false
    type: bool
  shared_key:
    description:
      - Pre-shared key. Required when I(state=present) and I(mode=p2p_shared_key).
      - Set to C(generate) to create a key if one does not already exist.
    type: str
  dh_length:
    description: DH parameter length.
    required: false
    default: 2048
    type: int
  ecdh_curve:
    description: Elliptic Curve to use for key exchange.
    required: false
    default: none
    choices: [ "none", "prime256v1", "secp384r1", "secp521r1" ]
    type: str
  data_ciphers_fallback:
    description: Fallback cryptographic algorithm.
    default: AES-256-CBC
    choices: [ 'AES-256-CBC', 'AES-256-GCM', 'AES-128-GCM', 'CHACHA20-POLY1305' ]
    type: str
  data_ciphers:
    description: Allowed cryptographic algorithms.
    choices: [ 'AES-256-CBC', 'AES-256-GCM', 'AES-128-GCM', 'CHACHA20-POLY1305' ]
    type: list
    elements: str
  ncp_enable:
    description: Set cipher negotiation on legacy clients. Omit to preserve it. OpenVPN 2.6 and later use C(data_ciphers) and ignore this option.
    type: bool
  digest:
    description:
      - 'Auth digest algorithm. The list of valid digest algorithms is determined from the output of C(openvpn --show-digests), but curently includes:'
      - BLAKE2b512, BLAKE2s256, KECCAK-KMAC-128, KECCAK-KMAC-256, MD5, MD5-SHA1, NULL, RIPEMD160, SHA1, SHA224, SHA256, SHA3-224, SHA3-256, SHA3-384, SHA3-512,
      - SHA384, SHA512, SHA512-224, SHA512-256, SHAKE128, SHAKE256
    default: SHA256
    type: str
  tunnel_network:
    description: IPv4 virtual network used for private communications between this client and client hosts expressed using CIDR notation.
    default: ''
    type: str
  tunnel_networkv6:
    description: IPv6 virtual network used for private communications between this client and client hosts expressed using CIDR notation.
    default: ''
    type: str
  remote_network:
    description: IPv4 networks that will be routed through the tunnel.
    default: ''
    type: str
  remote_networkv6:
    description: IPv6 networks that will be routed through the tunnel.
    default: ''
    type: str
  gwredir:
    description: Redirect IPv4 gateway.
    default: no
    type: bool
  gwredir6:
    description: Redirect IPv6 gateway.
    default: no
    type: bool
  maxclients:
    description: The maximum number of clients allowed to concurrently connect to this client.
    default: null
    type: int
  compression:
    description: Allowed compression to be used with this VPN instance.
    default: adaptive
    choices: ['adaptive', '']
    type: str
  compression_push:
    description: Push the selected Compression setting to connecting clients.
    default: no
    type: bool
  passtos:
    description: Set the TOS IP header value of tunnel packets to match the encapsulated packet value.
    default: no
    type: bool
  client2client:
    description: Allow communication between clients connected to this client.
    default: no
    type: bool
  dynamic_ip:
    description: Allow connected clients to retain their connections if their IP address changes.
    default: no
    type: bool
  topology:
    description: The method used to supply a virtual adapter IP address to clients when using TUN mode on IPv4.
    default: subnet
    choices: ['net30','subnet']
    type: str
  dns_domain:
    description: DNS default domain.
    default: ''
    type: str
  dns_client1:
    description: DNS client 1.
    default: ''
    type: str
  dns_client2:
    description: DNS client 2.
    default: ''
    type: str
  dns_client3:
    description: DNS client 3.
    default: ''
    type: str
  dns_client4:
    description: DNS client 4.
    default: ''
    type: str
  push_register_dns:
    description: Push DNS to client.
    default: no
    type: bool
  create_gw:
    description: Which gateway types to create.
    default: both
    choices: ['both','v4only','v6only']
    type: str
  verbosity_level:
    description: Verbosity level.
    default: 3
    type: int
  custom_options:
    description: Custom openvpn options.
    required: false
    default: null
    type: str
"""

EXAMPLES = r"""
- name: Add OpenVPN client
  pfsensible.core.pfsense_openvpn_client:
    name: OpenVPN Client
    server_addr: vpn.example.com
    ca: OpenVPN CA
    data_ciphers:
      - AES-256-GCM

- name: Delete OpenVPN client
  pfsensible.core.pfsense_openvpn_client:
    name: OpenVPN Client
    state: absent
"""

RETURN = r"""
shared_key:
    description:
      - The generated shared key, base64 encoded.
      - This is a secret. Ansible does not hide a value that a module creates, so set C(no_log) to C(true) on the task to keep the key out of
        the output and the logs. A registered result still holds it.
    returned: when `generate` is passed as the shared_key argument and a key is generated.
    type: str
    sample: |-
        IwojIDIwNDggYml0IE9wZW5WUE4gc3RhdGljIGtleQojCi0tLS0tQkVHSU4gT3BlblZQTiBTdGF0aWMga2V5IFYxLS0tLS0KNjFiY2E4MDk0ZmM4YjA3ZTZlMjE3NzRmNTI0YTIyOWYKNGMzZGZhMDVjZ
        Tc2ODVlN2NkNDc1N2I0OGM3ZmMzZDcKYzQzMjhjYzBmMWQ4Yjc2OTk2MjVjNzAwYmVkNzNhNWYKY2RjMjYzMTY2YThlMzVmYTk4NGU0OWVkZDg5MDNkZmMKMDc1ZTQyY2ZlOTM5NzUwYzhmMjc1YTY3MT
        kzMGRmMzEKMDY2Mzk1MjM2ZWRkYWQ3NDc3YmVjZjJmNDgyNzBlMjUKODM1N2JlMGE1MGUzY2Y0ZjllZTEyZTdkMmM4YTY2YzEKODUwNjBlODM5ZWUyMzdjNTZkZmUzNjA4NjU0NDhhYzgKNjhmM2JhYWQ
        4ODNjNDU3NTdlZTVjMWQ4ZDk5ZjM4ZjcKZGNiZDAwZmI3Nzc2ZWFlYjQ1ZmQwOTBjNGNlYTNmMGMKMzgzNDE0ZTJlYmU4MWNiZGIxZmNlN2M2YmFhMDlkMWYKMTU4OGUzNGRkYzUxY2NjOTE5NDNjNTFh
        OTI2OTE3NWQKNzZiZjdhOWI1ZmM3NDAyNmE3MTVkNGVmODVkYzY2Y2UKMWE5MWQwNjNhODIwZDY4MTc0ODlmYjJkZjNmYzY2MmMKMmU2OWZiMzNiMzM5MjdjYjUyNThkZDQ4M2NkNDE0Y2QKMDJhZWE3Z
        jA3MmNhZmEwOTY5Yjg5NWVjYzNiYmExNGQKLS0tLS1FTkQgT3BlblZQTiBTdGF0aWMga2V5IFYxLS0tLS0K
tls:
    description:
      - The generated tls key, base64 encoded.
      - This is a secret. Ansible does not hide a value that a module creates, so set C(no_log) to C(true) on the task to keep the key out of
        the output and the logs. A registered result still holds it.
    returned: when `generate` is passed as the tls argument and a key is generated.
    type: str
    sample: |-
        IwojIDIwNDggYml0IE9wZW5WUE4gc3RhdGljIGtleQojCi0tLS0tQkVHSU4gT3BlblZQTiBTdGF0aWMga2V5IFYxLS0tLS0KNjFiY2E4MDk0ZmM4YjA3ZTZlMjE3NzRmNTI0YTIyOWYKNGMzZGZhMDVjZ
        Tc2ODVlN2NkNDc1N2I0OGM3ZmMzZDcKYzQzMjhjYzBmMWQ4Yjc2OTk2MjVjNzAwYmVkNzNhNWYKY2RjMjYzMTY2YThlMzVmYTk4NGU0OWVkZDg5MDNkZmMKMDc1ZTQyY2ZlOTM5NzUwYzhmMjc1YTY3MT
        kzMGRmMzEKMDY2Mzk1MjM2ZWRkYWQ3NDc3YmVjZjJmNDgyNzBlMjUKODM1N2JlMGE1MGUzY2Y0ZjllZTEyZTdkMmM4YTY2YzEKODUwNjBlODM5ZWUyMzdjNTZkZmUzNjA4NjU0NDhhYzgKNjhmM2JhYWQ
        4ODNjNDU3NTdlZTVjMWQ4ZDk5ZjM4ZjcKZGNiZDAwZmI3Nzc2ZWFlYjQ1ZmQwOTBjNGNlYTNmMGMKMzgzNDE0ZTJlYmU4MWNiZGIxZmNlN2M2YmFhMDlkMWYKMTU4OGUzNGRkYzUxY2NjOTE5NDNjNTFh
        OTI2OTE3NWQKNzZiZjdhOWI1ZmM3NDAyNmE3MTVkNGVmODVkYzY2Y2UKMWE5MWQwNjNhODIwZDY4MTc0ODlmYjJkZjNmYzY2MmMKMmU2OWZiMzNiMzM5MjdjYjUyNThkZDQ4M2NkNDE0Y2QKMDJhZWE3Z
        jA3MmNhZmEwOTY5Yjg5NWVjYzNiYmExNGQKLS0tLS1FTkQgT3BlblZQTiBTdGF0aWMga2V5IFYxLS0tLS0K
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.core.plugins.module_utils.openvpn_client import (
    PFSenseOpenVPNClientModule,
    OPENVPN_CLIENT_ARGUMENT_SPEC,
    OPENVPN_CLIENT_REQUIRED_IF,
)


def main():
    module = AnsibleModule(argument_spec=OPENVPN_CLIENT_ARGUMENT_SPEC, required_if=OPENVPN_CLIENT_REQUIRED_IF, supports_check_mode=True)

    pfopenvpn = PFSenseOpenVPNClientModule(module)
    pfopenvpn.run(module.params)
    pfopenvpn.commit_changes()


if __name__ == "__main__":
    main()
