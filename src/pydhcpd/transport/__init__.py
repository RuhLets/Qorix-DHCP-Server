"""Ağ transport katmanı."""
from __future__ import annotations

from ..config.schema import Config
from .base import Address, Interface, PacketHandler, Transport


def create_transport(cfg: Config) -> Transport:
    if cfg.server.transport == "udp":
        from .udp import UdpTransport
        return UdpTransport(cfg.server.udp)
    from .linux import LinuxTransport
    return LinuxTransport(cfg.server.interfaces)


__all__ = ["Address", "Interface", "PacketHandler", "Transport", "create_transport"]
