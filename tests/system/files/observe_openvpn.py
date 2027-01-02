"""Read live OpenVPN management and tunnel interface state on pfSense."""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import xml.etree.ElementTree as ET


def management_status(instance, command):
    """Return a management command's response once the daemon answers."""
    path = "/var/etc/openvpn/{0}/sock".format(instance)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(2)
        try:
            connection.connect(path)
            connection.sendall((command + "\n").encode("ascii"))
            with connection.makefile(encoding="utf-8") as stream:
                lines = []
                for line in stream:
                    line = line.rstrip("\r\n")
                    if line == "END":
                        return lines
                    if line.startswith("ERROR:"):
                        raise RuntimeError("{0} {1} failed: {2}".format(instance, command, line))
                    if not line.startswith(">"):
                        lines.append(line)
                return lines
        except (FileNotFoundError, ConnectionRefusedError, ConnectionResetError, socket.timeout) as error:
            return [str(error)]


def interface_addresses(interface):
    # The tunnel interface may be missing while OpenVPN starts.
    result = subprocess.run(["/sbin/ifconfig", interface], capture_output=True, text=True, check=False)
    return re.findall(r"^\s+inet (\S+)", result.stdout, re.MULTILINE)


def daemon_pid(instance):
    pid_path = Path("/var/run/openvpn_{0}.pid".format(instance))
    try:
        return int(pid_path.read_text())
    except FileNotFoundError:
        return None


def observe_user_server(args, server_instance):
    """Resolve the fixture references independently of the module result."""
    config = Path("/cf/conf/config.xml").read_bytes()
    root = ET.fromstring(config)
    ca, cert = args.user_server
    server = root.find("openvpn/openvpn-server[vpnid='{0}']".format(args.server_id))
    fields = ("description", "mode", "authmode", "caref", "certref", "dh_length", "ecdh_curve")
    status = management_status(server_instance, "status 3")
    addresses = interface_addresses("ovpns{0}".format(args.server_id))
    pid = daemon_pid(server_instance)
    print(
        json.dumps(
            {
                "config_sha256": sha256(config).hexdigest(),
                "ca_ref": root.findtext("ca[descr='{0}']/refid".format(ca)),
                "cert_ref": root.findtext("cert[descr='{0}']/refid".format(cert)),
                "server": {field: server.findtext(field) for field in fields} if server is not None else None,
                "pid": pid,
                "status": status,
                "addresses": addresses,
            }
        )
    )
    responding = any(line.startswith("TITLE\t") for line in status)
    if server is None:
        return 0 if not (pid or responding or args.server_address in addresses) else 1
    return 0 if pid and responding and args.server_address in addresses else 1


def observe_override(common_name, server_instance):
    """Read the saved override and the file OpenVPN uses on client connection."""
    config = Path("/cf/conf/config.xml").read_bytes()
    entries = [entry for entry in ET.fromstring(config).findall("openvpn/openvpn-csc") if entry.findtext("common_name") == common_name]
    path = Path("/var/etc/openvpn") / server_instance / "csc" / common_name
    try:
        lines = path.read_text().splitlines()
    except FileNotFoundError:
        lines = None
    print(
        json.dumps(
            {
                "config_sha256": sha256(config).hexdigest(),
                "overrides": [{"disable": entry.findtext("disable"), "server_list": entry.findtext("server_list")} for entry in entries],
                "runtime": lines,
            }
        )
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("server_id", type=int)
    parser.add_argument("server_address")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--user-server", nargs=2, metavar=("CA", "CERT"))
    mode.add_argument("--override", metavar="CN")
    mode.add_argument("--client", nargs=3, metavar=("ID", "CN", "ADDRESS"))
    args = parser.parse_args()

    server_instance = "server{0}".format(args.server_id)
    if args.override:
        observe_override(args.override, server_instance)
        return 0
    if args.user_server:
        return observe_user_server(args, server_instance)

    client_id, common_name, client_address = args.client
    client_instance = "client{0}".format(int(client_id))
    server = management_status(server_instance, "status 3")
    client = management_status(client_instance, "state 1")
    pids = {"server": daemon_pid(server_instance), "client": daemon_pid(client_instance)}
    server_addresses = interface_addresses("ovpns{0}".format(args.server_id))
    client_addresses = interface_addresses("ovpnc{0}".format(int(client_id)))
    # The server reports the certificate common name and virtual IPv4 address.
    sessions = [line.split("\t") for line in server if line.startswith("CLIENT_LIST\t")]
    states = [line.split(",") for line in client]
    print(
        json.dumps(
            {
                "config_sha256": sha256(Path("/cf/conf/config.xml").read_bytes()).hexdigest(),
                "pids": pids,
                "server_status": server,
                "client_state": client,
                "server_interface_addresses": server_addresses,
                "client_interface_addresses": client_addresses,
            },
            indent=2,
        )
    )
    server_has_session = any(row[1] == common_name and row[3] == client_address for row in sessions)
    client_connected = any(row[1:4] == ["CONNECTED", "SUCCESS", client_address] for row in states)
    ready = server_has_session and client_connected and all(pids.values()) and args.server_address in server_addresses and client_address in client_addresses
    return 0 if ready else 1


if __name__ == "__main__":
    sys.exit(main())
