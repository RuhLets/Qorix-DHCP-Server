"""Geliştirme / test transport'u: tek UDP soketi, Windows/macOS/Linux'ta root gerektirmeden çalışır.

Gerçek ağ arayüzü yerine `interface_address` ile simüle edilmiş bir bağlantı adresi kullanılır
(scope seçimi buna göre yapılır). `reply_to_source` açıkken yanıtlar, RFC hedefi yerine
paketin geldiği adrese gönderilir; böylece istemci simülatörü yanıtları alabilir.
"""
from __future__ import annotations

import asyncio
import ctypes
import logging
import socket
import sys


def _disable_win_udp_connreset(sock: socket.socket) -> None:
    """Windows Winsock SIO_UDP_CONNRESET (0x9800000C) kapatır; ICMP Port Unreachable UDP alımını durdurmaz."""
    if not sys.platform.startswith("win"):
        return
    try:
        SIO_UDP_CONNRESET = 0x9800000C
        flag = ctypes.c_int(0)
        returned = ctypes.c_ulong(0)
        ctypes.windll.ws2_32.WSAIoctl(
            sock.fileno(), SIO_UDP_CONNRESET,
            ctypes.byref(flag), ctypes.sizeof(flag),
            None, 0, ctypes.byref(returned), None, None,
        )
    except Exception:  # noqa: BLE001
        pass

from ..config.schema import UdpTransportSettings
from .base import Address, Interface, PacketHandler, Transport

log = logging.getLogger("pydhcpd.transport.udp")


class _Protocol(asyncio.DatagramProtocol):
    def __init__(self, handler: PacketHandler, iface: Interface):
        self.handler = handler
        self.iface = iface

    def datagram_received(self, data: bytes, addr) -> None:
        self.handler(data, addr, self.iface)

    def error_received(self, exc: Exception) -> None:
        log.debug("UDP soket hatası: %s", exc)


class UdpTransport(Transport):
    def __init__(self, cfg: UdpTransportSettings):
        self.cfg = cfg
        self._tr: asyncio.DatagramTransport | None = None

    async def start(self, handler: PacketHandler) -> list[Interface]:
        iface = Interface(self.cfg.interface_name, self.cfg.interface_address)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        _disable_win_udp_connreset(sock)
        sock.bind((self.cfg.listen, self.cfg.port))
        sock.setblocking(False)
        loop = asyncio.get_running_loop()
        self._tr, _ = await loop.create_datagram_endpoint(lambda: _Protocol(handler, iface), sock=sock)
        log.warning("GELİŞTİRME MODU: udp://%s:%d (simüle arayüz %s=%s, reply_to_source=%s)",
                    self.cfg.listen, self.cfg.port, iface.name, iface.address, self.cfg.reply_to_source)
        return [iface]

    def send(self, iface: Interface, data: bytes, dest: Address, source: Address | None = None) -> None:
        if self._tr is None:
            return
        target = source if (self.cfg.reply_to_source and source) else dest
        self._tr.sendto(data, target)

    async def stop(self) -> None:
        if self._tr:
            self._tr.close()
            self._tr = None
