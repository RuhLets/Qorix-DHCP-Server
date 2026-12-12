"""Ağ transport soyutlaması. DHCP motoru soket detaylarını bilmez."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from ipaddress import IPv4Address
from typing import Callable

Address = tuple[str, int]


@dataclass(frozen=True)
class Interface:
    name: str
    address: IPv4Address


PacketHandler = Callable[[bytes, Address, Interface], None]


class Transport(ABC):
    """Paket alıp gönderen katman. Üretimde LinuxTransport, test/geliştirmede UdpTransport."""

    @abstractmethod
    async def start(self, handler: PacketHandler) -> list[Interface]:
        """Dinlemeye başlar, dinlenen arayüzleri döndürür."""

    @abstractmethod
    def send(self, iface: Interface, data: bytes, dest: Address, source: Address | None = None) -> None:
        """dest: RFC 2131'e göre hesaplanmış hedef. source: isteğin geldiği adres."""

    @abstractmethod
    async def stop(self) -> None: ...
