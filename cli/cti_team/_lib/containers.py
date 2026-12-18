# What the two reverse-engineering containers share: the address of a server that publishes no port.
#
# Each server is alone on an internal Docker network (no route out). Docker cannot publish a port
# of such a network, so the tool's url names the container itself, and the network made for it is
# the /29 around that address.

from __future__ import annotations

import ipaddress
import socket
import subprocess
from urllib.parse import urlparse


# A url that cannot be the address of a container started by cti-team: the message says why.
class AddressError(ValueError):
    pass


# The container's address and its network, read from the tool's url. `port` is the server's own.
def network_of(url: str, port: int, tool: str) -> tuple[str, str]:
    parsed = urlparse(url)
    try:
        address, given = ipaddress.IPv4Address(parsed.hostname or ""), parsed.port
    except ValueError:
        address, given = None, None
    if address is None or address.is_loopback or not address.is_private:
        raise AddressError(f"the url of the {tool} tool ({url}) must name the container's own address, a private "
                           f"IPv4 one such as http://172.31.88.2:{port}/mcp: no port is published on 127.0.0.1")
    if given != port:
        raise AddressError(f"the url of the {tool} tool ({url}) must use port {port}, the server's own")
    network = ipaddress.ip_network(f"{address}/29", strict=False)
    # The first address of the network is the workstation's side of it.
    if address in (network.network_address, network.network_address + 1, network.broadcast_address):
        raise AddressError(f"{address} cannot be the container's address in {network}: take one from "
                           f"{network.network_address + 2} to {network.broadcast_address - 1}")
    return str(address), str(network)


# Whether something listens at the url's host and port. Short on purpose: while the container is
# stopped its network does not exist, and nothing answers at its address.
def listening(url: str, seconds: float = 1.0) -> bool:
    parsed = urlparse(url)
    try:
        with socket.create_connection((parsed.hostname or "", parsed.port or 80), timeout=seconds):
            return True
    except (OSError, ValueError):
        return False


# The networks Docker has now (a running container of any workspace holds one). Best effort: an
# empty list when docker does not answer.
def taken_networks() -> list:
    form = "{{range .IPAM.Config}}{{.Subnet}} {{end}}"
    try:
        names = subprocess.run(["docker", "network", "ls", "--quiet"], capture_output=True, text=True, timeout=20)
        if names.returncode != 0 or not names.stdout.split():
            return []
        shown = subprocess.run(["docker", "network", "inspect", "--format", form, *names.stdout.split()],
                               capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return []
    found = []
    for word in shown.stdout.split():
        try:
            found.append(ipaddress.ip_network(word, strict=False))
        except ValueError:
            continue
    return found
