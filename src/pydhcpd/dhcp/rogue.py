"""Ağda yetkisiz (Rogue) DHCP sunucusu tespiti (saf UDP/67 DISCOVER yoklaması)."""
from __future__ import annotations

import random
import socket
import time
from typing import Any

from ..protocol.options import decode_option, option_name
from ..protocol.packet import (BOOTREQUEST, BROADCAST_FLAG, DHCPDISCOVER, DHCPOFFER,
                               OPT_MSG_TYPE, OPT_PRL, DHCPPacket, PacketError)


def probe_dhcp_servers(timeout: float = 0.9,
                       extra_targets: list[tuple[str, int]] | None = None) -> list[dict[str, Any]]:
    """Ağda yanıt veren DHCP sunucularını tespit eder."""
    xid = random.randint(1, 0xFFFFFFFF)
    mac = bytes([0x02, 0xDE, 0xAD, random.randint(1, 254), random.randint(1, 254), random.randint(1, 254)])
    pkt = DHCPPacket(
        op=BOOTREQUEST, xid=xid, flags=BROADCAST_FLAG, chaddr=mac,
        options={OPT_MSG_TYPE: bytes([DHCPDISCOVER]), OPT_PRL: bytes([1, 3, 6, 15, 51])},
    ).build()

    found: dict[str, dict[str, Any]] = {}
    targets: list[tuple[str, int]] = [("255.255.255.255", 67)]
    if extra_targets:
        targets.extend(extra_targets)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.settimeout(0.25)
        sock.bind(("0.0.0.0", 0))
        for dst in targets:
            try:
                sock.sendto(pkt, dst)
            except OSError:
                pass
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                data, addr = sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                rep = DHCPPacket.parse(data)
            except PacketError:
                continue
            if rep.xid != xid or rep.msg_type != DHCPOFFER:
                continue
            sid = str(rep.server_id or addr[0])
            key = f"{sid}:{addr[1]}"
            if key in found:
                continue
            decoded = {option_name(c): decode_option(c, v) for c, v in rep.options.items()}
            found[key] = {
                "server_id": sid,
                "source_ip": addr[0],
                "port": addr[1],
                "offered_ip": str(rep.yiaddr),
                "router": decoded.get("router"),
                "dns_servers": decoded.get("dns_servers"),
                "domain_name": decoded.get("domain_name", ""),
            }
    finally:
        sock.close()
    return list(found.values())
