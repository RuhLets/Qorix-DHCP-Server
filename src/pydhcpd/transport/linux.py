"""Üretim transport'u: arayüz başına SO_BINDTODEVICE'lı UDP/67 soketi (yalnızca Linux)."""
from __future__ import annotations

import asyncio
import logging
import socket
import struct
from ipaddress import IPv4Address

from .base import Address, Interface, PacketHandler, Transport

log = logging.getLogger("pydhcpd.transport.linux")

SERVER_PORT = 67
SIOCGIFADDR = 0x8915
SO_BINDTODEVICE = getattr(socket, "SO_BINDTODEVICE", 25)


def get_interface_ipv4(ifname: str) -> IPv4Address:
    import fcntl  # Linux'a özgü

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        res = fcntl.ioctl(s.fileno(), SIOCGIFADDR, struct.pack("256s", ifname.encode()[:15]))
        return IPv4Address(res[20:24])
    finally:
        s.close()


class _Protocol(asyncio.DatagramProtocol):
    def __init__(self, handler: PacketHandler, iface: Interface):
        self.handler = handler
        self.iface = iface

    def datagram_received(self, data: bytes, addr) -> None:
        self.handler(data, addr, self.iface)

    def error_received(self, exc: Exception) -> None:
        log.warning("%s soket hatası: %s", self.iface.name, exc)


class LinuxTransport(Transport):
    def __init__(self, interfaces: list[str], port: int = SERVER_PORT):
        self.interface_names = interfaces
        self.port = port
        self._transports: dict[str, asyncio.DatagramTransport] = {}

    def _open_socket(self, ifname: str) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, ifname.encode())
        sock.bind(("0.0.0.0", self.port))
        sock.setblocking(False)
        return sock

    async def start(self, handler: PacketHandler) -> list[Interface]:
        loop = asyncio.get_running_loop()
        result = []
        for name in self.interface_names:
            ip = None
            for attempt in range(5):
                try:
                    ip = get_interface_ipv4(name)
                    break
                except OSError as e:
                    if attempt == 4:
                        raise
                    log.warning("%s arayüzü IP bekleniyor (%d/5): %s", name, attempt + 1, e)
                    await asyncio.sleep(1.0)
            assert ip is not None
            iface = Interface(name, ip)
            tr, _ = await loop.create_datagram_endpoint(lambda i=iface: _Protocol(handler, i),
                                                        sock=self._open_socket(name))
            self._transports[name] = tr  # type: ignore[assignment]
            result.append(iface)
            log.info("Dinleniyor: %s (%s) udp/%d", name, iface.address, self.port)
        return result

    def send(self, iface: Interface, data: bytes, dest: Address, source: Address | None = None) -> None:
        tr = self._transports.get(iface.name)
        if tr is None or tr.is_closing():
            return
        try:
            tr.sendto(data, dest)
        except OSError as e:
            log.warning("%s gönderim hatası (%s): %s", iface.name, dest, e)

    async def stop(self) -> None:
        for tr in self._transports.values():
            tr.close()
        self._transports.clear()
